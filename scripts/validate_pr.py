#!/usr/bin/env python3
"""Validate Theta plugin index repository and optionally fetch + scan packages."""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from build_index import build_index
from build_stats import read_locales
from market_schema import (
    CODE_PACKAGE_MAX_BYTES,
    DATA_PACKAGE_MAX_BYTES,
    SCRIPT_PACKAGE_MAX_BYTES,
    MarketValidationError,
    validate_index_bytes,
    validate_market_url,
)
from verify_index import load_trusted_der_keys


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def download_https_bounded(url: str, dest: pathlib.Path, max_bytes: int) -> str:
    """Download a package over HTTPS with <= 5 manual redirects and return SHA-256 hex."""
    current = validate_market_url(url, "download")
    opener = urllib.request.build_opener(_NoRedirect)
    for hop in range(6):
        req = urllib.request.Request(
            current, headers={"User-Agent": "theta-plugins-validator/1"}
        )
        try:
            resp = opener.open(req, timeout=30)
            status = resp.status
            headers = resp.headers
        except urllib.error.HTTPError as err:
            if err.code in (301, 302, 303, 307, 308):
                if hop == 5:
                    raise MarketValidationError(f"Too many redirects downloading {url}") from err
                loc = err.headers.get("Location")
                if not loc:
                    raise MarketValidationError(f"Redirect without Location from {current}") from err
                current = validate_market_url(
                    urllib.parse.urljoin(current, loc), f"redirect[{hop}]"
                )
                continue
            raise MarketValidationError(f"HTTP {err.code} downloading {current}") from err

        with resp:
            if not (200 <= status <= 299):
                raise MarketValidationError(f"Unexpected HTTP {status} for {current}")
            declared = headers.get("Content-Length")
            if declared and declared.isdigit() and int(declared) > max_bytes:
                raise MarketValidationError(f"Package exceeds {max_bytes} bytes: {current}")
            digest = hashlib.sha256()
            total = 0
            with dest.open("wb") as out:
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise MarketValidationError(f"Package exceeds {max_bytes} bytes: {current}")
                    digest.update(chunk)
                    out.write(chunk)
            return digest.hexdigest()
    raise MarketValidationError(f"Download failed for {url}")


def verify_package_with_scanner(
    scanner_bin: pathlib.Path,
    pkg_path: pathlib.Path,
    entry: dict[str, Any],
    version: dict[str, Any],
) -> dict[str, Any]:
    proc = subprocess.run(
        [str(scanner_bin), str(pkg_path)],
        capture_output=True,
        text=True,
        check=False,
        timeout=180,
    )
    if proc.returncode != 0:
        detail = (proc.stdout or proc.stderr).strip()[-1000:]
        raise MarketValidationError(
            f"plugin-scanner rejected {entry['id']} v{version['versionCode']} "
            f"(rc={proc.returncode}): {detail}"
        )
    report = json.loads(proc.stdout)
    if report.get("schema") != 1 or report.get("accepted") is not True:
        raise MarketValidationError(
            f"Scanner did not accept {entry['id']} v{version['versionCode']}"
        )
    if report.get("pluginId") != entry["id"]:
        raise MarketValidationError(
            f"Scanner pluginId '{report.get('pluginId')}' != '{entry['id']}'"
        )
    allowed_scanner_types = {"code", "dex"} if entry["type"] == "code" else {entry["type"]}
    if report.get("type") not in allowed_scanner_types:
        raise MarketValidationError(
            f"Scanner type '{report.get('type')}' != '{entry['type']}'"
        )
    if report.get("sha256") != version["sha256"]:
        raise MarketValidationError(
            f"Scanner sha256 '{report.get('sha256')}' != '{version['sha256']}'"
        )
    signers = report.get("signerSha256")
    if not isinstance(signers, list):
        raise MarketValidationError("Scanner report missing signerSha256 array")
    if entry["type"] in {"data", "script"}:
        if signers:
            raise MarketValidationError(
                f"{entry['type']} package {entry['id']} unexpectedly has APK signers: {signers}"
            )
    else:
        expected_signers = (
            []
            if entry["type"] == "hook" and version["signerFingerprint"] is None
            else [version["signerFingerprint"]]
        )
        if signers != expected_signers:
            raise MarketValidationError(
                f"Scanner signerSha256 {signers} != {expected_signers}"
            )
    return report


def validate_repository(
    repo_root: pathlib.Path,
    *,
    fetch_packages: bool = False,
    scanner_bin: pathlib.Path | None = None,
    only_plugins: set[str] | None = None,
    require_keys: bool = False,
) -> tuple[dict[str, Any], list[str]]:
    keys_dir = repo_root / "keys"
    if require_keys or any(keys_dir.glob("*.pub.der")):
        load_trusted_der_keys(keys_dir)

    raw_index = build_index(repo_root)
    parsed = validate_index_bytes(raw_index)
    for entry in parsed["entries"]:
        read_locales(repo_root, entry["id"])

    report_lines = [
        "### Theta Plugins Index Validation Summary",
        f"- Total plugins: **{len(parsed['entries'])}**",
        f"- Review model: `{parsed['reviewModel']}`",
    ]

    if fetch_packages:
        with tempfile.TemporaryDirectory() as td:
            work = pathlib.Path(td)
            checked = 0
            for entry in parsed["entries"]:
                if only_plugins is not None and entry["id"] not in only_plugins:
                    continue
                if entry["revoked"]:
                    continue
                limit = {
                    "data": DATA_PACKAGE_MAX_BYTES,
                    "script": SCRIPT_PACKAGE_MAX_BYTES,
                    "code": CODE_PACKAGE_MAX_BYTES,
                    "hook": CODE_PACKAGE_MAX_BYTES,
                }[entry["type"]]
                for version in entry["versions"]:
                    if version["revoked"]:
                        continue
                    ext = "zip" if entry["type"] in {"data", "script"} else "apk"
                    dest = work / f"{entry['id']}-{version['versionCode']}.{ext}"
                    actual_sha = None
                    last_err: Exception | None = None
                    for url in version["mirrors"]:
                        try:
                            actual_sha = download_https_bounded(url, dest, limit)
                            break
                        except Exception as exc:
                            last_err = exc
                    if actual_sha is None:
                        raise MarketValidationError(
                            f"All mirrors failed for {entry['id']} v{version['versionCode']}: {last_err}"
                        )
                    if actual_sha != version["sha256"]:
                        raise MarketValidationError(
                            f"SHA-256 mismatch for {entry['id']} v{version['versionCode']}: "
                            f"expected {version['sha256']}, got {actual_sha}"
                        )
                    checked += 1
                    scan_note = "hash verified"
                    if scanner_bin is not None:
                        scan = verify_package_with_scanner(scanner_bin, dest, entry, version)
                        endpoints = scan.get("endpoints") or []
                        perms = scan.get("permissions") or []
                        scan_note = (
                            f"scanner PASS (endpoints={len(endpoints)}, permissions={len(perms)})"
                        )
                    report_lines.append(
                        f"- `{entry['id']}` v`{version['version']}` (`{version['versionCode']}`, "
                        f"`{entry['type']}`): {scan_note}"
                    )
            report_lines.append(f"- Packages verified: **{checked}**")

    return parsed, report_lines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate Theta plugins index PR")
    parser.add_argument("--root", type=pathlib.Path, default=SCRIPT_DIR.parent)
    parser.add_argument("--fetch-packages", action="store_true")
    parser.add_argument("--scanner-bin", type=pathlib.Path, default=None)
    parser.add_argument("--only-plugin", action="append", default=None)
    parser.add_argument("--require-keys", action="store_true")
    parser.add_argument("--report-out", type=pathlib.Path, default=None)
    args = parser.parse_args(argv)

    only = set(args.only_plugin) if args.only_plugin else None
    _, lines = validate_repository(
        args.root,
        fetch_packages=args.fetch_packages,
        scanner_bin=args.scanner_bin,
        only_plugins=only,
        require_keys=args.require_keys,
    )
    summary = "\n".join(lines) + "\n"
    if args.report_out:
        args.report_out.write_text(summary, encoding="utf-8")
    print(summary, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
