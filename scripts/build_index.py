#!/usr/bin/env python3
"""Deterministically build v1/index.json from config/ and plugins/**."""
from __future__ import annotations

import argparse
import json
import pathlib
import sys
import time
import urllib.request
from typing import Any

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from market_schema import (
    MARKET_INDEX_MAX_BYTES,
    MarketValidationError,
    loads_strict_json,
    require_data_string,
    require_int,
    validate_index_bytes,
    validate_market_url,
    validate_meta,
    validate_version,
)


def _load_json_file(path: pathlib.Path) -> dict[str, Any]:
    return loads_strict_json(path.read_bytes())


def load_plugins(
    plugins_dir: pathlib.Path, extra_mirror_prefixes: list[str]
) -> list[dict[str, Any]]:
    if not plugins_dir.exists():
        return []
    entries: list[dict[str, Any]] = []
    for plugin_dir in sorted(p for p in plugins_dir.iterdir() if p.is_dir()):
        meta_path = plugin_dir / "meta.json"
        if not meta_path.is_file():
            raise MarketValidationError(f"Missing meta.json in {plugin_dir}")
        meta = validate_meta(_load_json_file(meta_path), str(meta_path))
        if meta["id"] != plugin_dir.name:
            raise MarketValidationError(
                f"Directory name '{plugin_dir.name}' must match meta.id '{meta['id']}'"
            )

        versions_dir = plugin_dir / "versions"
        if not versions_dir.is_dir():
            raise MarketValidationError(f"Missing versions/ directory in {plugin_dir}")
        version_files = sorted(versions_dir.glob("*.json"))
        if not version_files:
            raise MarketValidationError(f"No version files in {versions_dir}")

        versions: list[dict[str, Any]] = []
        seen_codes: set[int] = set()
        for vf in version_files:
            v = validate_version(_load_json_file(vf), meta["type"], str(vf))
            expected_stem = str(v["versionCode"])
            if vf.stem != expected_stem:
                raise MarketValidationError(
                    f"Version filename '{vf.name}' must match versionCode '{expected_stem}.json'"
                )
            if v["versionCode"] in seen_codes:
                raise MarketValidationError(
                    f"Duplicate versionCode {v['versionCode']} for {meta['id']}"
                )
            seen_codes.add(v["versionCode"])
            if extra_mirror_prefixes and not meta["revoked"] and not v["revoked"]:
                ext = "zip" if meta["type"] in {"data", "script"} else "apk"
                rel = f"packages/{meta['id']}/{v['versionCode']}/{v['sha256'][:16]}.{ext}"
                prepended = [f"{prefix.rstrip('/')}/{rel}" for prefix in extra_mirror_prefixes]
                merged: list[str] = []
                for url in [*prepended, *v["mirrors"]]:
                    if url not in merged:
                        merged.append(url)
                v["mirrors"] = merged[:8]
            versions.append(v)

        versions.sort(key=lambda item: item["versionCode"])
        entry = dict(meta)
        entry["versions"] = versions
        entries.append(entry)

    entries.sort(key=lambda item: item["id"])
    return entries


def read_previous_generated_at(
    prev_file: pathlib.Path | None, prev_url: str | None
) -> int:
    raw: bytes | None = None
    if prev_file is not None and prev_file.is_file():
        raw = prev_file.read_bytes()
    elif prev_url:
        try:
            validate_market_url(prev_url, "prev_index_url")
            req = urllib.request.Request(
                prev_url, headers={"User-Agent": "theta-plugins-index-builder/1"}
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                if resp.status == 200:
                    raw = resp.read(MARKET_INDEX_MAX_BYTES + 1)
        except Exception as exc:
            print(
                f"Note: could not fetch previous index from {prev_url} ({exc}); starting fresh timestamp",
                file=sys.stderr,
            )
    if not raw:
        return 0
    try:
        prev = validate_index_bytes(raw)
        return int(prev["generatedAtEpochMs"])
    except Exception as exc:
        print(f"Note: ignoring invalid previous index ({exc})", file=sys.stderr)
        return 0


def build_index(
    repo_root: pathlib.Path,
    *,
    now_ms: int | None = None,
    prev_generated_ms: int = 0,
) -> bytes:
    market_cfg = _load_json_file(repo_root / "config" / "market.json")
    schema = require_int(market_cfg, "schema", "config/market.json")
    if schema != 1:
        raise MarketValidationError(f"Unsupported config schema: {schema}")
    review_model = require_data_string(market_cfg, "reviewModel", "config/market.json")
    validity_days = require_int(market_cfg, "validityDays", "config/market.json")
    if not (1 <= validity_days <= 90):
        raise MarketValidationError(f"validityDays out of range (1..90): {validity_days}")

    mirrors_cfg_path = repo_root / "config" / "trusted-mirrors.json"
    extra_prefixes: list[str] = []
    if mirrors_cfg_path.is_file():
        mirrors_cfg = _load_json_file(mirrors_cfg_path)
        raw_prefixes = mirrors_cfg.get("packageMirrorPrefixes", [])
        if not isinstance(raw_prefixes, list):
            raise MarketValidationError("packageMirrorPrefixes must be a list")
        for idx, prefix in enumerate(raw_prefixes):
            if not isinstance(prefix, str):
                raise MarketValidationError(f"packageMirrorPrefixes[{idx}] must be string")
            extra_prefixes.append(
                validate_market_url(prefix, f"packageMirrorPrefixes[{idx}]")
            )

    base_now = int(time.time() * 1000) if now_ms is None else now_ms
    generated_at = max(base_now, prev_generated_ms + 1) if prev_generated_ms > 0 else base_now
    expires_at = generated_at + validity_days * 86_400 * 1000

    entries = load_plugins(repo_root / "plugins", extra_prefixes)
    payload = {
        "schema": 1,
        "generatedAtEpochMs": generated_at,
        "expiresAtEpochMs": expires_at,
        "reviewModel": review_model,
        "entries": entries,
    }
    raw = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    validate_index_bytes(raw)
    return raw


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build signed-ready Theta v1/index.json")
    parser.add_argument("--root", type=pathlib.Path, default=SCRIPT_DIR.parent)
    parser.add_argument("--out", type=pathlib.Path, required=True)
    parser.add_argument("--now-ms", type=int, default=None)
    parser.add_argument("--prev-index-file", type=pathlib.Path, default=None)
    parser.add_argument("--prev-index-url", type=str, default=None)
    args = parser.parse_args(argv)

    prev_gen = read_previous_generated_at(args.prev_index_file, args.prev_index_url)
    raw = build_index(args.root, now_ms=args.now_ms, prev_generated_ms=prev_gen)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(raw)
    parsed = json.loads(raw.decode("utf-8"))
    print(
        f"Built {args.out} ({len(raw)} bytes, {len(parsed['entries'])} plugins, "
        f"generated={parsed['generatedAtEpochMs']}, expires={parsed['expiresAtEpochMs']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
