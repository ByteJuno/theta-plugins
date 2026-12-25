#!/usr/bin/env python3
"""Convert a structured GitHub plugin submission Issue into a validated PR payload."""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
import tempfile
from typing import Any
import zipfile

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from market_schema import (
    CODE_PACKAGE_MAX_BYTES,
    DATA_PACKAGE_MAX_BYTES,
    HEX64_RE,
    SCRIPT_PACKAGE_MAX_BYTES,
    MarketValidationError,
    loads_strict_json,
    require_data_string,
    require_int,
    validate_market_url,
    validate_meta,
    validate_plugin_id,
    validate_version,
)
from validate_pr import download_https_bounded, validate_repository, verify_package_with_scanner

MAX_MANIFEST_BYTES = 64 * 1024
NO_RESPONSE_SENTINEL = "_No response_"

FIELD_ALIASES = {
    "submission kind / 提交类型": "submission_kind",
    "submission kind": "submission_kind",
    "submission_kind": "submission_kind",
    "plugin id / 插件 id": "plugin_id",
    "plugin id": "plugin_id",
    "plugin_id": "plugin_id",
    "plugin type / 插件类型": "plugin_type",
    "plugin type": "plugin_type",
    "plugin_type": "plugin_type",
    "display name / 显示名称": "name",
    "display name": "name",
    "name": "name",
    "summary / 简介": "summary",
    "summary": "summary",
    "author / 作者": "author",
    "author": "author",
    "package https url / 安装包直链": "package_url",
    "package https url": "package_url",
    "package_url": "package_url",
    "source repository url / 源码仓库地址": "repository_url",
    "source repository url": "repository_url",
    "repository_url": "repository_url",
    "source commit sha / 源码 commit": "commit",
    "source commit sha": "commit",
    "commit": "commit",
    "issue / report url / 问题反馈地址": "report_url",
    "issue / report url": "report_url",
    "report_url": "report_url",
    "notes / 补充说明": "notes",
    "notes": "notes",
}


def parse_issue_form_body(body: str) -> dict[str, str]:
    """Parse GitHub Issue Form markdown (`### Label\\n\\nvalue`) into normalized keys."""
    fields: dict[str, str] = {}
    current_key: str | None = None
    buffer: list[str] = []

    def flush() -> None:
        if current_key is None:
            return
        value = "\n".join(buffer).strip()
        if value == NO_RESPONSE_SENTINEL:
            value = ""
        fields[current_key] = value

    for line in body.replace("\r\n", "\n").splitlines():
        heading = re.match(r"^###\s+(.+?)\s*$", line)
        if heading:
            flush()
            raw_label = heading.group(1).strip().lower()
            current_key = FIELD_ALIASES.get(raw_label)
            buffer = []
            continue
        if current_key is not None:
            buffer.append(line)
    flush()
    return fields


def _parse_submission_kind(raw: str) -> str:
    value = raw.strip().lower()
    if value.startswith("new"):
        return "new"
    if value.startswith("update"):
        return "update"
    raise MarketValidationError(f"Unknown submission kind: {raw!r} (expected 'new' or 'update')")


def _parse_plugin_type(raw: str) -> str:
    value = raw.strip().lower()
    for kind in ("data", "script", "code", "hook"):
        if value == kind or value.startswith(f"{kind} ") or value.startswith(f"{kind}("):
            return kind
    raise MarketValidationError(
        f"Unknown plugin type: {raw!r} (expected 'data', 'script', 'code', or 'hook')"
    )


def _read_zip_json(zf: zipfile.ZipFile, name: str) -> dict[str, Any] | None:
    try:
        info = zf.getinfo(name)
    except KeyError:
        return None
    if info.file_size > MAX_MANIFEST_BYTES:
        raise MarketValidationError(f"Manifest {name} exceeds {MAX_MANIFEST_BYTES} bytes")
    with zf.open(info, "r") as fh:
        raw = fh.read(MAX_MANIFEST_BYTES + 1)
    return loads_strict_json(raw, max_bytes=MAX_MANIFEST_BYTES)


def extract_manifest_metadata(
    pkg_path: pathlib.Path,
    plugin_id: str,
    plugin_type: str,
) -> dict[str, Any]:
    """Read manifest metadata directly from ZIP/APK without executing any package code."""
    try:
        zf = zipfile.ZipFile(pkg_path, "r")
    except zipfile.BadZipFile as exc:
        raise MarketValidationError(f"Invalid archive: {exc}") from exc

    with zf:
        if plugin_type in {"data", "script"}:
            manifest = _read_zip_json(zf, "theta-plugin.json")
            if manifest is None:
                raise MarketValidationError("Missing theta-plugin.json at ZIP root")
            m_id = require_data_string(manifest, "id", "theta-plugin.json")
            m_type = require_data_string(manifest, "type", "theta-plugin.json")
            if m_id != plugin_id:
                raise MarketValidationError(f"Manifest id '{m_id}' != requested '{plugin_id}'")
            if m_type != plugin_type:
                raise MarketValidationError(f"Manifest type '{m_type}' != requested '{plugin_type}'")
            version = require_data_string(manifest, "version", "theta-plugin.json")
            version_code = require_int(manifest, "versionCode", "theta-plugin.json")
            api_level = require_int(manifest, "apiLevel", "theta-plugin.json")
            return {"version": version, "versionCode": version_code, "apiLevel": api_level}

        if plugin_type == "code":
            manifest = _read_zip_json(zf, "assets/theta-plugin.json")
            if manifest is None:
                raise MarketValidationError("Missing assets/theta-plugin.json in APK")
            m_id = require_data_string(manifest, "id", "assets/theta-plugin.json")
            m_type = require_data_string(manifest, "type", "assets/theta-plugin.json")
            if m_id != plugin_id:
                raise MarketValidationError(f"Manifest id '{m_id}' != requested '{plugin_id}'")
            if m_type not in {"code", "dex"}:
                raise MarketValidationError(
                    f"Code APK manifest type '{m_type}' must be 'dex' or 'code'"
                )
            version = require_data_string(manifest, "version", "assets/theta-plugin.json")
            version_code = require_int(manifest, "versionCode", "assets/theta-plugin.json")
            api_level = require_int(manifest, "apiLevel", "assets/theta-plugin.json")
            return {"version": version, "versionCode": version_code, "apiLevel": api_level}

        # hook APK
        hook_manifest = _read_zip_json(zf, "assets/theta-hook.json")
        plugin_manifest = _read_zip_json(zf, "assets/theta-plugin.json")
        if hook_manifest is None:
            raise MarketValidationError("Missing assets/theta-hook.json in Hook APK")
        h_id = require_data_string(hook_manifest, "id", "assets/theta-hook.json")
        if h_id != plugin_id:
            raise MarketValidationError(f"Hook manifest id '{h_id}' != requested '{plugin_id}'")
        h_version_code = (
            require_int(hook_manifest, "versionCode", "assets/theta-hook.json")
            if "versionCode" in hook_manifest
            else require_int(hook_manifest, "version", "assets/theta-hook.json")
        )
        h_api = (
            require_int(hook_manifest, "apiLevel", "assets/theta-hook.json")
            if "apiLevel" in hook_manifest
            else 1
        )
        h_version_str = str(h_version_code)
        if plugin_manifest is not None:
            p_id = require_data_string(plugin_manifest, "id", "assets/theta-plugin.json")
            p_code = require_int(plugin_manifest, "versionCode", "assets/theta-plugin.json")
            p_api = (
                require_int(plugin_manifest, "apiLevel", "assets/theta-plugin.json")
                if "apiLevel" in plugin_manifest
                else h_api
            )
            if p_id != h_id or p_code != h_version_code:
                raise MarketValidationError(
                    "assets/theta-plugin.json does not agree with assets/theta-hook.json"
                )
            h_api = p_api
            if "version" in plugin_manifest and isinstance(plugin_manifest["version"], str):
                h_version_str = require_data_string(plugin_manifest, "version", "assets/theta-plugin.json")
        return {"version": h_version_str, "versionCode": h_version_code, "apiLevel": h_api}


def _resolve_signer_from_report(
    report: dict[str, Any],
    plugin_id: str,
    plugin_type: str,
    actual_sha256: str,
) -> str | None:
    if report.get("schema") != 1 or report.get("accepted") is not True:
        raise MarketValidationError("plugin-scanner did not accept the submitted package")
    if report.get("pluginId") != plugin_id:
        raise MarketValidationError(
            f"Scanner pluginId '{report.get('pluginId')}' != '{plugin_id}'"
        )
    allowed_types = {"code", "dex"} if plugin_type == "code" else {plugin_type}
    if report.get("type") not in allowed_types:
        raise MarketValidationError(
            f"Scanner type '{report.get('type')}' != '{plugin_type}'"
        )
    if report.get("sha256") != actual_sha256:
        raise MarketValidationError(
            f"Scanner sha256 '{report.get('sha256')}' != '{actual_sha256}'"
        )
    signers = report.get("signerSha256")
    if not isinstance(signers, list):
        raise MarketValidationError("Scanner report missing signerSha256 array")
    if plugin_type in {"data", "script"}:
        if signers:
            raise MarketValidationError(f"{plugin_type} package must not have APK signers")
        return None
    if plugin_type == "code":
        if len(signers) != 1 or not isinstance(signers[0], str) or not HEX64_RE.fullmatch(signers[0]):
            raise MarketValidationError("Code APK must have exactly one valid SHA-256 signer")
        return signers[0]
    # hook APK: optional signer
    if not signers:
        return None
    if len(signers) != 1 or not isinstance(signers[0], str) or not HEX64_RE.fullmatch(signers[0]):
        raise MarketValidationError("Hook APK must have 0 or 1 valid SHA-256 signers")
    return signers[0]


def process_submission(
    repo_root: pathlib.Path,
    *,
    issue_number: int,
    issue_author: str,
    issue_body: str,
    scanner_bin: pathlib.Path | None = None,
    scanner_report_file: pathlib.Path | None = None,
) -> dict[str, Any]:
    fields = parse_issue_form_body(issue_body)
    kind = _parse_submission_kind(fields.get("submission_kind", ""))
    plugin_id = validate_plugin_id(fields.get("plugin_id", "").strip(), "submission")
    plugin_type = _parse_plugin_type(fields.get("plugin_type", ""))
    package_url = validate_market_url(fields.get("package_url", "").strip(), "package_url")
    repo_url = validate_market_url(fields.get("repository_url", "").strip(), "repository_url")
    commit = fields.get("commit", "").strip().lower()
    raw_report_url = fields.get("report_url", "").strip()
    report_url = validate_market_url(
        raw_report_url or f"{repo_url.rstrip('/')}/issues",
        "report_url",
    )

    plugin_dir = repo_root / "plugins" / plugin_id
    meta_path = plugin_dir / "meta.json"
    if kind == "new":
        if meta_path.exists():
            raise MarketValidationError(
                f"Plugin '{plugin_id}' already exists; use submission kind 'update' instead"
            )
        name = fields.get("name", "").strip()
        summary = " ".join(fields.get("summary", "").split())
        author = fields.get("author", "").strip() or issue_author.strip()
        meta_obj = validate_meta(
            {
                "id": plugin_id,
                "type": plugin_type,
                "name": name,
                "summary": summary,
                "author": author,
                "repositoryUrl": repo_url,
                "reportUrl": report_url,
                "revoked": False,
            },
            "meta.json",
        )
    else:
        if not meta_path.is_file():
            raise MarketValidationError(
                f"Plugin '{plugin_id}' does not exist yet; use submission kind 'new' instead"
            )
        existing_meta = validate_meta(loads_strict_json(meta_path.read_bytes()), str(meta_path))
        if existing_meta["type"] != plugin_type:
            raise MarketValidationError(
                f"Existing plugin type is '{existing_meta['type']}', not '{plugin_type}'"
            )
        meta_obj = existing_meta

    limit = {
        "data": DATA_PACKAGE_MAX_BYTES,
        "script": SCRIPT_PACKAGE_MAX_BYTES,
        "code": CODE_PACKAGE_MAX_BYTES,
        "hook": CODE_PACKAGE_MAX_BYTES,
    }[plugin_type]
    ext = "zip" if plugin_type in {"data", "script"} else "apk"

    with tempfile.TemporaryDirectory() as td:
        pkg_path = pathlib.Path(td) / f"{plugin_id}.{ext}"
        actual_sha256 = download_https_bounded(package_url, pkg_path, limit)
        manifest_meta = extract_manifest_metadata(pkg_path, plugin_id, plugin_type)

        version_code = manifest_meta["versionCode"]
        version_path = plugin_dir / "versions" / f"{version_code}.json"
        if version_path.exists():
            raise MarketValidationError(
                f"Version code {version_code} already exists for '{plugin_id}'"
            )

        signer_fingerprint: str | None = None
        if plugin_type in {"code", "hook"}:
            if scanner_report_file is not None:
                report = loads_strict_json(scanner_report_file.read_bytes())
                signer_fingerprint = _resolve_signer_from_report(
                    report, plugin_id, plugin_type, actual_sha256
                )
            elif scanner_bin is not None:
                import subprocess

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
                        f"plugin-scanner rejected {plugin_id} v{version_code}: {detail}"
                    )
                report = json.loads(proc.stdout)
                signer_fingerprint = _resolve_signer_from_report(
                    report, plugin_id, plugin_type, actual_sha256
                )
            else:
                raise MarketValidationError(
                    f"plugin-scanner is required to verify {plugin_type} APK signer fingerprint"
                )
        elif scanner_bin is not None or scanner_report_file is not None:
            report = (
                loads_strict_json(scanner_report_file.read_bytes())
                if scanner_report_file is not None
                else verify_package_with_scanner(
                    scanner_bin,  # type: ignore[arg-type]
                    pkg_path,
                    {"id": plugin_id, "type": plugin_type},
                    {
                        "versionCode": version_code,
                        "sha256": actual_sha256,
                        "signerFingerprint": None,
                    },
                )
            )
            _resolve_signer_from_report(report, plugin_id, plugin_type, actual_sha256)

        version_obj = validate_version(
            {
                "version": manifest_meta["version"],
                "versionCode": version_code,
                "apiLevel": manifest_meta["apiLevel"],
                "sha256": actual_sha256,
                "signerFingerprint": signer_fingerprint,
                "mirrors": [package_url],
                "reviewSummary": "reviewed_source",
                "repositoryUrl": repo_url,
                "commit": commit,
                "revoked": False,
            },
            plugin_type,
            f"versions/{version_code}.json",
        )

    created_files: list[pathlib.Path] = []
    created_dirs: list[pathlib.Path] = []
    try:
        if not plugin_dir.exists():
            plugin_dir.mkdir(parents=True)
            created_dirs.append(plugin_dir)
        versions_dir = plugin_dir / "versions"
        if not versions_dir.exists():
            versions_dir.mkdir(parents=True)
            created_dirs.append(versions_dir)
        if kind == "new":
            meta_path.write_text(
                json.dumps(meta_obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
            )
            created_files.append(meta_path)
        version_path.write_text(
            json.dumps(version_obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        created_files.append(version_path)

        validate_repository(repo_root)
    except Exception:
        for fp in reversed(created_files):
            fp.unlink(missing_ok=True)
        for dp in reversed(created_dirs):
            try:
                dp.rmdir()
            except OSError:
                pass
        raise

    rel_files = [str(p.relative_to(repo_root)) for p in created_files]
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "-", plugin_id).strip("-")
    branch = f"submit/issue-{issue_number}-{slug}-v{version_code}"
    action_label = "Add" if kind == "new" else "Update"
    title = f"feat(plugins): {action_label} {plugin_id} v{version_obj['version']} (#{issue_number})"
    body_lines = [
        f"Automated submission generated from #{issue_number} (submitted by @{issue_author}).",
        "",
        f"- **Plugin ID**: `{plugin_id}`",
        f"- **Type**: `{plugin_type}`",
        f"- **Version**: `{version_obj['version']}` (`versionCode={version_code}`, `apiLevel={version_obj['apiLevel']}`)",
        f"- **SHA-256**: `{actual_sha256}`",
        f"- **Signer**: `{signer_fingerprint or 'none'}`",
        f"- **Source**: {repo_url} @ `{commit}`",
        f"- **Package**: {package_url}",
        "",
        "### Files",
        *[f"- `{rel}`" for rel in rel_files],
        "",
        f"Closes #{issue_number}",
    ]
    return {
        "branch": branch,
        "title": title,
        "body": "\n".join(body_lines) + "\n",
        "pluginId": plugin_id,
        "type": plugin_type,
        "kind": kind,
        "version": version_obj["version"],
        "versionCode": version_code,
        "apiLevel": version_obj["apiLevel"],
        "sha256": actual_sha256,
        "signerFingerprint": signer_fingerprint,
        "files": rel_files,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate plugin index PR files from an Issue")
    parser.add_argument("--root", type=pathlib.Path, default=SCRIPT_DIR.parent)
    parser.add_argument("--event-path", type=pathlib.Path, default=None)
    parser.add_argument("--issue-body-file", type=pathlib.Path, default=None)
    parser.add_argument("--issue-number", type=int, default=0)
    parser.add_argument("--issue-author", type=str, default="contributor")
    parser.add_argument("--scanner-bin", type=pathlib.Path, default=None)
    parser.add_argument("--scanner-report-file", type=pathlib.Path, default=None)
    parser.add_argument("--result-out", type=pathlib.Path, required=True)
    args = parser.parse_args(argv)

    if args.event_path is not None:
        event = json.loads(args.event_path.read_text(encoding="utf-8"))
        issue = event["issue"]
        issue_number = int(issue["number"])
        issue_author = str(issue["user"]["login"])
        issue_body = str(issue.get("body") or "")
    elif args.issue_body_file is not None:
        issue_number = args.issue_number
        issue_author = args.issue_author
        issue_body = args.issue_body_file.read_text(encoding="utf-8")
    else:
        raise SystemExit("Provide either --event-path or --issue-body-file")

    result = process_submission(
        args.root,
        issue_number=issue_number,
        issue_author=issue_author,
        issue_body=issue_body,
        scanner_bin=args.scanner_bin,
        scanner_report_file=args.scanner_report_file,
    )
    args.result_out.write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(f"Prepared {result['pluginId']} v{result['version']} ({result['versionCode']}) on {result['branch']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
