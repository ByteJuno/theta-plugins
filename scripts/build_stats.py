#!/usr/bin/env python3
"""Aggregate public GitHub Releases download counts and repo stars into v1/stats.json.

This companion file keeps strict v1/index.json untouched so older Theta clients
continue to parse and verify the signed index without any schema change.
"""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import json
import os
import pathlib
import re
import sys
import time
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from build_index import build_index
from market_schema import (
    MarketValidationError,
    loads_strict_json,
    require_allowed_keys,
    require_int,
    validate_index_bytes,
    validate_market_url,
)

STATS_MAX_BYTES = 1 * 1024 * 1024
STATS_TOP_KEYS = frozenset({"schema", "generatedAtEpochMs", "plugins"})
STATS_PLUGIN_KEYS = frozenset({"downloads", "stars", "latestPublishedAtEpochMs", "versions", "iconBase64", "locales"})
STATS_VERSION_KEYS = frozenset({"downloads", "publishedAtEpochMs"})

RELEASE_ASSET_PATH_RE = re.compile(r"^/([^/]+)/([^/]+)/releases/download/([^/]+)/(.+)$")
GITHUB_REPO_PATH_RE = re.compile(r"^/([^/]+)/([^/]+?)(?:\.git)?/?$")
DEFAULT_SHARED_REPOS = frozenset({"bytejuno/theta", "bytejuno/theta-plugins"})


def parse_github_release_asset(url: str) -> tuple[str, str, str, str] | None:
    """Return (owner, repo, tag, asset_name) for GitHub Releases download URLs."""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return None
    if parts.scheme != "https" or parts.netloc.lower() != "github.com":
        return None
    match = RELEASE_ASSET_PATH_RE.match(parts.path)
    if not match:
        return None
    owner, repo, raw_tag, raw_asset = match.groups()
    if "/" in urllib.parse.unquote(raw_asset):
        return None
    tag = urllib.parse.unquote(raw_tag)
    asset_name = urllib.parse.unquote(raw_asset)
    if not owner or not repo or not tag or not asset_name:
        return None
    return owner, repo, tag, asset_name


def parse_github_repo(url: str) -> tuple[str, str] | None:
    """Return (owner, repo) for a GitHub repository URL."""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return None
    if parts.scheme != "https" or parts.netloc.lower() != "github.com":
        return None
    match = GITHUB_REPO_PATH_RE.match(parts.path)
    if not match:
        return None
    owner, repo = match.groups()
    if not owner or not repo:
        return None
    return owner, repo


def parse_iso_utc_to_epoch_ms(raw: str | None) -> int | None:
    if not raw or not isinstance(raw, str):
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return max(0, int(dt.timestamp() * 1000))
    except ValueError:
        return None


def _default_github_get_json(url: str, token: str | None) -> dict[str, Any]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "theta-plugins-stats/1",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=15) as resp:
        raw = resp.read(2 * 1024 * 1024)
    return json.loads(raw.decode("utf-8"))


def _validate_optional_nonneg_int(obj: dict[str, Any], key: str, ctx: str) -> int | None:
    if key not in obj or obj[key] is None:
        return None
    value = obj[key]
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise MarketValidationError(f"{ctx}: '{key}' must be null or a non-negative integer")
    return value


ICON_MAX_BYTES = 12 * 1024
LOCALES_MAX_BYTES = 16 * 1024
LOCALES_MAX_COUNT = 16
LOCALE_TAG_RE = re.compile(r"^[a-z]{2,3}(?:-[a-z0-9]{2,8})*$")
LOCALE_ENTRY_KEYS = frozenset({"name", "summary"})


def _validate_locale_text(value: Any, max_len: int, ctx: str) -> str:
    if not isinstance(value, str):
        raise MarketValidationError(f"{ctx}: must be a string")
    if not value.strip() or len(value) > max_len or any(ord(ch) < 0x20 for ch in value):
        raise MarketValidationError(f"{ctx}: invalid string value")
    return value


def validate_locales_obj(obj: Any, ctx: str) -> dict[str, dict[str, str]]:
    """Validate optional per-plugin BCP-47 localization table."""
    if not isinstance(obj, dict) or not (1 <= len(obj) <= LOCALES_MAX_COUNT):
        raise MarketValidationError(f"{ctx}: 'locales' must be an object with 1..{LOCALES_MAX_COUNT} entries")
    cleaned: dict[str, dict[str, str]] = {}
    for raw_tag, raw_entry in obj.items():
        if not isinstance(raw_tag, str):
            raise MarketValidationError(f"{ctx}: locale tag must be a string")
        tag = raw_tag.strip().replace("_", "-").lower()
        if not LOCALE_TAG_RE.fullmatch(tag):
            raise MarketValidationError(f"{ctx}: invalid locale tag '{raw_tag}'")
        if tag in cleaned:
            raise MarketValidationError(f"{ctx}: duplicate locale tag '{tag}'")
        if not isinstance(raw_entry, dict):
            raise MarketValidationError(f"{ctx}.{tag}: locale entry must be an object")
        require_allowed_keys(raw_entry, LOCALE_ENTRY_KEYS, f"{ctx}.{tag}")
        if not raw_entry:
            raise MarketValidationError(f"{ctx}.{tag}: locale entry must include 'name' or 'summary'")
        item: dict[str, str] = {}
        if "name" in raw_entry:
            item["name"] = _validate_locale_text(raw_entry["name"], 200, f"{ctx}.{tag}.name")
        if "summary" in raw_entry:
            item["summary"] = _validate_locale_text(raw_entry["summary"], 2048, f"{ctx}.{tag}.summary")
        cleaned[tag] = item
    return cleaned


def read_locales(root: pathlib.Path, plugin_id: str) -> dict[str, dict[str, str]] | None:
    folder = root / "plugins" / plugin_id
    if folder.is_symlink() or folder.resolve().parent != (root / "plugins").resolve():
        return None
    path = folder / "i18n.json"
    if path.is_symlink():
        raise MarketValidationError(f"{path}: symlink is not allowed")
    if not path.is_file():
        return None
    raw = path.read_bytes()
    parsed = loads_strict_json(raw, max_bytes=LOCALES_MAX_BYTES)
    return validate_locales_obj(parsed, str(path))


def valid_icon_header(raw: bytes) -> bool:
    """Bound dimensions before publication. Clients still validate the actual decode."""
    if not 24 <= len(raw) <= ICON_MAX_BYTES:
        return False
    if raw.startswith(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"):
        width = int.from_bytes(raw[16:20], "big")
        height = int.from_bytes(raw[20:24], "big")
    elif raw[:4] == b"RIFF" and raw[8:12] == b"WEBP" and len(raw) >= 30:
        if raw[12:16] == b"VP8X":
            width = 1 + int.from_bytes(raw[24:27], "little")
            height = 1 + int.from_bytes(raw[27:30], "little")
        elif raw[12:16] == b"VP8L" and raw[20] == 0x2F:
            bits = int.from_bytes(raw[21:25], "little")
            width, height = (bits & 16383) + 1, ((bits >> 14) & 16383) + 1
        elif raw[12:16] == b"VP8 " and raw[23:26] == b"\x9d\x01\x2a":
            width = int.from_bytes(raw[26:28], "little") & 16383
            height = int.from_bytes(raw[28:30], "little") & 16383
        else:
            return False
    else:
        return False
    return 0 < width <= 512 and 0 < height <= 512


def read_icon(root: pathlib.Path, plugin_id: str) -> str | None:
    folder = root / "plugins" / plugin_id
    if folder.is_symlink() or folder.resolve().parent != (root / "plugins").resolve():
        return None
    for name in ("icon.png", "icon.webp"):
        path = folder / name
        if path.is_symlink() or not path.is_file():
            continue
        with path.open("rb") as src:
            raw = src.read(ICON_MAX_BYTES + 1)
        if valid_icon_header(raw):
            return base64.b64encode(raw).decode("ascii")
    return None


def validate_stats_bytes(raw: bytes) -> dict[str, Any]:
    """Strictly validate v1/stats.json payload."""
    obj = loads_strict_json(raw, max_bytes=STATS_MAX_BYTES)
    require_allowed_keys(obj, STATS_TOP_KEYS, "stats")
    schema = require_int(obj, "schema", "stats")
    if schema != 1:
        raise MarketValidationError(f"stats: unsupported schema {schema}")
    generated = require_int(obj, "generatedAtEpochMs", "stats")
    if generated < 0:
        raise MarketValidationError("stats: generatedAtEpochMs must be >= 0")
    plugins = obj.get("plugins")
    if not isinstance(plugins, dict):
        raise MarketValidationError("stats: 'plugins' must be an object")
    for plugin_id, p_obj in plugins.items():
        if not isinstance(plugin_id, str) or not isinstance(p_obj, dict):
            raise MarketValidationError("stats: plugin entries must be objects keyed by id")
        ctx = f"stats.plugins[{plugin_id}]"
        require_allowed_keys(p_obj, STATS_PLUGIN_KEYS, ctx)
        if "locales" in p_obj:
            validate_locales_obj(p_obj["locales"], f"{ctx}.locales")
        if "iconBase64" in p_obj:
            icon = p_obj["iconBase64"]
            try:
                valid = isinstance(icon, str) and valid_icon_header(base64.b64decode(icon, validate=True))
            except ValueError:
                valid = False
            if not valid:
                raise MarketValidationError(f"{ctx}: invalid icon")
        downloads = require_int(p_obj, "downloads", ctx)
        if downloads < 0:
            raise MarketValidationError(f"{ctx}: downloads must be >= 0")
        _validate_optional_nonneg_int(p_obj, "stars", ctx)
        _validate_optional_nonneg_int(p_obj, "latestPublishedAtEpochMs", ctx)
        versions = p_obj.get("versions")
        if not isinstance(versions, dict):
            raise MarketValidationError(f"{ctx}: 'versions' must be an object")
        for code_key, v_obj in versions.items():
            if not isinstance(code_key, str) or not code_key.isdigit() or not isinstance(v_obj, dict):
                raise MarketValidationError(f"{ctx}: version entries must be keyed by versionCode")
            v_ctx = f"{ctx}.versions[{code_key}]"
            require_allowed_keys(v_obj, STATS_VERSION_KEYS, v_ctx)
            v_dl = require_int(v_obj, "downloads", v_ctx)
            if v_dl < 0:
                raise MarketValidationError(f"{v_ctx}: downloads must be >= 0")
            _validate_optional_nonneg_int(v_obj, "publishedAtEpochMs", v_ctx)
    return obj


def read_previous_stats(
    prev_file: pathlib.Path | None,
    prev_url: str | None,
) -> dict[str, Any]:
    raw: bytes | None = None
    if prev_file is not None and prev_file.is_file():
        raw = prev_file.read_bytes()
    elif prev_url:
        try:
            validate_market_url(prev_url, "prev_stats_url")
            req = urllib.request.Request(
                prev_url, headers={"User-Agent": "theta-plugins-stats/1"}
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                if resp.status == 200:
                    raw = resp.read(STATS_MAX_BYTES + 1)
        except Exception as exc:
            print(
                f"Note: could not fetch previous stats from {prev_url} ({exc}); starting fresh",
                file=sys.stderr,
            )
    if not raw:
        return {}
    try:
        parsed = validate_stats_bytes(raw)
        return parsed.get("plugins", {})
    except Exception as exc:
        print(f"Note: ignoring invalid previous stats ({exc})", file=sys.stderr)
        return {}


def load_shared_repos(repo_root: pathlib.Path | None) -> set[str]:
    shared = set(DEFAULT_SHARED_REPOS)
    if repo_root is None:
        return shared
    market_cfg = repo_root / "config" / "market.json"
    if not market_cfg.is_file():
        return shared
    try:
        cfg = loads_strict_json(market_cfg.read_bytes())
        theta_repo = cfg.get("thetaRepo")
        if isinstance(theta_repo, str) and "/" in theta_repo:
            shared.add(theta_repo.strip().lower())
    except Exception:
        pass
    return shared


def _find_release_asset(release: dict[str, Any], asset_name: str) -> dict[str, Any] | None:
    assets = release.get("assets")
    if not isinstance(assets, list):
        return None
    for asset in assets:
        if not isinstance(asset, dict):
            continue
        name = asset.get("name")
        if isinstance(name, str) and (name == asset_name or urllib.parse.unquote(name) == asset_name):
            return asset
    return None


def build_stats(
    index_obj: dict[str, Any],
    *,
    now_ms: int | None = None,
    prev_plugins: dict[str, Any] | None = None,
    shared_repos: set[str] | None = None,
    github_token: str | None = None,
    fetch_json: Callable[[str, str | None], dict[str, Any]] | None = None,
    offline: bool = False,
    repo_root: pathlib.Path | None = None,
) -> bytes:
    timestamp = int(time.time() * 1000) if now_ms is None else now_ms
    prev_map = prev_plugins if isinstance(prev_plugins, dict) else {}
    shared = {r.lower() for r in (shared_repos if shared_repos is not None else DEFAULT_SHARED_REPOS)}
    getter = fetch_json or _default_github_get_json

    release_cache: dict[tuple[str, str, str], dict[str, Any] | None] = {}
    repo_cache: dict[tuple[str, str], dict[str, Any] | None] = {}

    def get_release(owner: str, repo: str, tag: str) -> dict[str, Any] | None:
        key = (owner.lower(), repo.lower(), tag)
        if key in release_cache:
            return release_cache[key]
        if offline:
            release_cache[key] = None
            return None
        quoted_tag = urllib.parse.quote(tag, safe="")
        url = f"https://api.github.com/repos/{owner}/{repo}/releases/tags/{quoted_tag}"
        try:
            data = getter(url, github_token)
            release_cache[key] = data if isinstance(data, dict) else None
        except Exception as exc:
            print(f"Warning: failed to fetch release {owner}/{repo}@{tag}: {exc}", file=sys.stderr)
            release_cache[key] = None
        return release_cache[key]

    def get_repo(owner: str, repo: str) -> dict[str, Any] | None:
        key = (owner.lower(), repo.lower())
        if key in repo_cache:
            return repo_cache[key]
        if offline:
            repo_cache[key] = None
            return None
        url = f"https://api.github.com/repos/{owner}/{repo}"
        try:
            data = getter(url, github_token)
            repo_cache[key] = data if isinstance(data, dict) else None
        except Exception as exc:
            print(f"Warning: failed to fetch repo {owner}/{repo}: {exc}", file=sys.stderr)
            repo_cache[key] = None
        return repo_cache[key]

    plugins_out: dict[str, Any] = {}
    for entry in sorted(index_obj.get("entries", []), key=lambda item: item["id"]):
        plugin_id = entry["id"]
        prev_plugin = prev_map.get(plugin_id) if isinstance(prev_map.get(plugin_id), dict) else {}
        prev_versions = (
            prev_plugin.get("versions") if isinstance(prev_plugin.get("versions"), dict) else {}
        )

        versions_out: dict[str, Any] = {}
        total_downloads = 0
        latest_pub_ms: int | None = None

        for version in sorted(entry.get("versions", []), key=lambda item: item["versionCode"]):
            code_str = str(version["versionCode"])
            prev_ver = prev_versions.get(code_str) if isinstance(prev_versions.get(code_str), dict) else {}

            seen_assets: set[tuple[str, str, str, str]] = set()
            matched_any = False
            saw_github_mirror = False
            ver_downloads = 0
            ver_pub_ms: int | None = None

            for mirror in version.get("mirrors", []):
                parsed = parse_github_release_asset(mirror)
                if not parsed:
                    continue
                saw_github_mirror = True
                owner, repo, tag, asset_name = parsed
                dedup_key = (owner.lower(), repo.lower(), tag, asset_name)
                if dedup_key in seen_assets:
                    continue
                seen_assets.add(dedup_key)

                release = get_release(owner, repo, tag)
                if release is None:
                    continue
                asset = _find_release_asset(release, asset_name)
                if asset is None:
                    continue
                matched_any = True
                raw_dl = asset.get("download_count", 0)
                if isinstance(raw_dl, int) and not isinstance(raw_dl, bool):
                    ver_downloads += max(0, raw_dl)
                pub_ms = parse_iso_utc_to_epoch_ms(
                    release.get("published_at") or asset.get("updated_at")
                )
                if pub_ms is not None and (ver_pub_ms is None or pub_ms > ver_pub_ms):
                    ver_pub_ms = pub_ms

            if not matched_any:
                prev_dl = prev_ver.get("downloads", 0)
                ver_downloads = max(0, prev_dl) if isinstance(prev_dl, int) and not isinstance(prev_dl, bool) else 0
                prev_pub = prev_ver.get("publishedAtEpochMs")
                ver_pub_ms = prev_pub if isinstance(prev_pub, int) and not isinstance(prev_pub, bool) and prev_pub >= 0 else None
                if saw_github_mirror and not offline and not prev_ver:
                    print(
                        f"Warning: using 0 downloads for {plugin_id} v{code_str} (no matching release asset)",
                        file=sys.stderr,
                    )

            versions_out[code_str] = {
                "downloads": ver_downloads,
                "publishedAtEpochMs": ver_pub_ms,
            }
            total_downloads += ver_downloads
            if ver_pub_ms is not None and (latest_pub_ms is None or ver_pub_ms > latest_pub_ms):
                latest_pub_ms = ver_pub_ms

        stars: int | None = None
        repo_parsed = parse_github_repo(entry.get("repositoryUrl", ""))
        if repo_parsed is not None:
            r_owner, r_repo = repo_parsed
            slug = f"{r_owner}/{r_repo}".lower()
            if slug not in shared:
                repo_info = get_repo(r_owner, r_repo)
                if isinstance(repo_info, dict):
                    raw_stars = repo_info.get("stargazers_count")
                    if isinstance(raw_stars, int) and not isinstance(raw_stars, bool):
                        stars = max(0, raw_stars)
                else:
                    prev_stars = prev_plugin.get("stars")
                    if isinstance(prev_stars, int) and not isinstance(prev_stars, bool) and prev_stars >= 0:
                        stars = prev_stars

        plugins_out[plugin_id] = {
            "downloads": total_downloads,
            "stars": stars,
            "latestPublishedAtEpochMs": latest_pub_ms,
            "versions": versions_out,
        }

    payload = {
        "schema": 1,
        "generatedAtEpochMs": timestamp,
        "plugins": plugins_out,
    }
    encoded = (json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    # Keep the existing 1 MiB companion budget. Statistics always take priority,
    # followed by localized metadata, then optional preview icons.
    if repo_root is not None:
        remaining = STATS_MAX_BYTES - len(encoded)
        for plugin_id, item in plugins_out.items():
            locales = read_locales(repo_root, plugin_id)
            if locales:
                cost = len(json.dumps({"locales": locales}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) + 16
                if cost <= remaining:
                    item["locales"] = locales
                    remaining -= cost
        for plugin_id, item in plugins_out.items():
            icon = read_icon(repo_root, plugin_id)
            if icon and len(icon) + 32 <= remaining:
                item["iconBase64"] = icon
                remaining -= len(icon) + 32
        encoded = (json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    validate_stats_bytes(encoded)
    return encoded


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build Theta plugin market v1/stats.json")
    parser.add_argument("--root", type=pathlib.Path, default=SCRIPT_DIR.parent)
    parser.add_argument("--index", type=pathlib.Path, default=None)
    parser.add_argument("--out", type=pathlib.Path, required=True)
    parser.add_argument("--prev-stats-file", type=pathlib.Path, default=None)
    parser.add_argument("--prev-stats-url", type=str, default=None)
    parser.add_argument("--now-ms", type=int, default=None)
    parser.add_argument("--offline", action="store_true")
    args = parser.parse_args(argv)

    if args.index is not None:
        index_obj = validate_index_bytes(args.index.read_bytes())
    else:
        index_obj = validate_index_bytes(build_index(args.root))

    prev_plugins = (
        {}
        if args.offline and args.prev_stats_file is None and args.prev_stats_url is None
        else read_previous_stats(args.prev_stats_file, args.prev_stats_url)
    )
    token = os.environ.get("GITHUB_TOKEN", "").strip() or None
    raw = build_stats(
        index_obj,
        now_ms=args.now_ms,
        prev_plugins=prev_plugins,
        shared_repos=load_shared_repos(args.root),
        github_token=token,
        offline=args.offline,
        repo_root=args.root,
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(raw)
    parsed = json.loads(raw.decode("utf-8"))
    total_dl = sum(item["downloads"] for item in parsed["plugins"].values())
    print(
        f"Built {args.out} ({len(raw)} bytes, {len(parsed['plugins'])} plugins, "
        f"total_downloads={total_dl})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
