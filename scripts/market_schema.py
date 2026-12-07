#!/usr/bin/env python3
"""Strict schema validator mirroring Theta's MarketIndex.kt byte-for-byte.

Every check here corresponds directly to:
  app/src/main/kotlin/io/github/bytejuno/thetacore/plugin/market/MarketIndex.kt
  app/src/main/kotlin/io/github/bytejuno/thetacore/plugin/PluginDataManifest.kt
  app/src/main/kotlin/io/github/bytejuno/thetacore/plugin/PluginState.kt
"""
from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlsplit

MARKET_INDEX_MAX_BYTES = 2 * 1024 * 1024
DATA_PACKAGE_MAX_BYTES = 16 * 1024 * 1024
SCRIPT_PACKAGE_MAX_BYTES = 16 * 1024 * 1024
CODE_PACKAGE_MAX_BYTES = 64 * 1024 * 1024
ED25519_SPKI_DER_LEN = 44
ED25519_SIG_LEN = 64

PLUGIN_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")

VALID_TYPES = frozenset({"data", "script", "code", "hook"})
VALID_REVIEW_MODELS = frozenset({"single_maintainer", "dual_review"})

TOP_LEVEL_KEYS = frozenset(
    {"schema", "generatedAtEpochMs", "expiresAtEpochMs", "reviewModel", "entries"}
)
ENTRY_KEYS = frozenset(
    {
        "id",
        "type",
        "name",
        "summary",
        "author",
        "repositoryUrl",
        "reportUrl",
        "revoked",
        "revokedReason",
        "versions",
    }
)
META_KEYS = ENTRY_KEYS - {"versions"}
VERSION_KEYS = frozenset(
    {
        "version",
        "versionCode",
        "apiLevel",
        "sha256",
        "signerFingerprint",
        "mirrors",
        "reviewSummary",
        "repositoryUrl",
        "commit",
        "revoked",
        "revokedReason",
    }
)


class MarketValidationError(ValueError):
    """Raised when any manifest, version, or compiled index violates Theta's contract."""


def _no_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise MarketValidationError(f"Duplicate JSON key: {k!r}")
        obj[k] = v
    return obj


def loads_strict_json(raw: bytes, *, max_bytes: int = MARKET_INDEX_MAX_BYTES) -> dict[str, Any]:
    if len(raw) > max_bytes:
        raise MarketValidationError(f"JSON exceeds {max_bytes} bytes ({len(raw)} bytes)")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise MarketValidationError(f"Invalid UTF-8: {exc}") from exc
    try:
        parsed = json.loads(text, object_pairs_hook=_no_duplicate_pairs)
    except json.JSONDecodeError as exc:
        raise MarketValidationError(f"Invalid JSON syntax: {exc}") from exc
    if not isinstance(parsed, dict):
        raise MarketValidationError("JSON root must be an object")
    return parsed


def require_allowed_keys(obj: dict[str, Any], allowed: frozenset[str], ctx: str) -> None:
    unknown = set(obj.keys()) - allowed
    if unknown:
        raise MarketValidationError(f"{ctx}: unknown field(s): {sorted(unknown)}")


def require_data_string(obj: dict[str, Any], key: str, ctx: str) -> str:
    if key not in obj or not isinstance(obj[key], str):
        raise MarketValidationError(f"{ctx}: '{key}' must be a non-empty string")
    value = obj[key]
    if not value.strip() or len(value) > 2048 or any(ord(ch) < 0x20 for ch in value):
        raise MarketValidationError(f"{ctx}: invalid string value for '{key}'")
    return value


def require_int(obj: dict[str, Any], key: str, ctx: str) -> int:
    if key not in obj:
        raise MarketValidationError(f"{ctx}: missing integer '{key}'")
    value = obj[key]
    if isinstance(value, bool) or not isinstance(value, int):
        raise MarketValidationError(f"{ctx}: '{key}' must be an integer")
    return value


def validate_plugin_id(plugin_id: str, ctx: str) -> str:
    if len(plugin_id) > 200 or not PLUGIN_ID_RE.match(plugin_id):
        raise MarketValidationError(f"{ctx}: invalid plugin id '{plugin_id}'")
    return plugin_id


def validate_market_url(raw: str, ctx: str) -> str:
    if len(raw) > 2048 or any(ord(ch) < 0x20 for ch in raw):
        raise MarketValidationError(f"{ctx}: URL exceeds limit or contains control chars")
    parts = urlsplit(raw)
    if parts.scheme != "https":
        raise MarketValidationError(f"{ctx}: URL must use https:// ({raw})")
    if not parts.hostname:
        raise MarketValidationError(f"{ctx}: URL missing host ({raw})")
    if parts.username is not None or parts.password is not None:
        raise MarketValidationError(f"{ctx}: URL must not contain credentials ({raw})")
    if parts.fragment:
        raise MarketValidationError(f"{ctx}: URL must not contain fragment ({raw})")
    return raw


def validate_revocation(obj: dict[str, Any], ctx: str) -> tuple[bool, str | None]:
    if "revoked" not in obj or not isinstance(obj["revoked"], bool):
        raise MarketValidationError(f"{ctx}: 'revoked' must be a boolean")
    revoked = obj["revoked"]
    if "revokedReason" in obj:
        # Mirror MarketIndex.kt:144: if ("revokedReason" in json) dataString(json, "revokedReason")
        reason = require_data_string(obj, "revokedReason", ctx)
        if not revoked:
            raise MarketValidationError(
                f"{ctx}: omit 'revokedReason' when 'revoked' is false"
            )
        return revoked, reason
    if revoked:
        raise MarketValidationError(f"{ctx}: revoked entries require a non-empty 'revokedReason'")
    return False, None


def validate_version(
    version_obj: dict[str, Any], plugin_type: str, ctx: str
) -> dict[str, Any]:
    require_allowed_keys(version_obj, VERSION_KEYS, ctx)
    version = require_data_string(version_obj, "version", ctx)
    version_code = require_int(version_obj, "versionCode", ctx)
    if version_code <= 0:
        raise MarketValidationError(f"{ctx}: 'versionCode' must be > 0")
    api_level = require_int(version_obj, "apiLevel", ctx)
    # SDK API levels 1 and 2 are supported; mirror the index's positive Int range.
    if not (1 <= api_level <= 2_147_483_647):
        raise MarketValidationError(f"{ctx}: invalid 'apiLevel': {api_level}")

    sha256 = require_data_string(version_obj, "sha256", ctx)
    if not HEX64_RE.match(sha256):
        raise MarketValidationError(f"{ctx}: 'sha256' must be 64 lowercase hex chars")

    signer = version_obj.get("signerFingerprint")
    if plugin_type in {"data", "script"}:
        if signer is not None:
            raise MarketValidationError(
                f"{ctx}: {plugin_type} packages must have signerFingerprint = null"
            )
    elif plugin_type == "code" or signer is not None:
        if not isinstance(signer, str) or not HEX64_RE.fullmatch(signer):
            raise MarketValidationError(
                f"{ctx}: {plugin_type} packages require 64 lowercase hex 'signerFingerprint'"
            )

    mirrors = version_obj.get("mirrors")
    if not isinstance(mirrors, list) or not (1 <= len(mirrors) <= 8):
        raise MarketValidationError(f"{ctx}: 'mirrors' must be an array of 1..8 HTTPS URLs")
    clean_mirrors: list[str] = []
    for idx, url in enumerate(mirrors):
        if not isinstance(url, str):
            raise MarketValidationError(f"{ctx}: mirrors[{idx}] must be a string")
        clean_mirrors.append(validate_market_url(url, f"{ctx}.mirrors[{idx}]"))
    if len(set(clean_mirrors)) != len(clean_mirrors):
        raise MarketValidationError(f"{ctx}: duplicate URL in 'mirrors'")

    review_summary = require_data_string(version_obj, "reviewSummary", ctx)
    if review_summary != "reviewed_source":
        raise MarketValidationError(f"{ctx}: 'reviewSummary' must be 'reviewed_source'")

    repo_url = validate_market_url(
        require_data_string(version_obj, "repositoryUrl", ctx), f"{ctx}.repositoryUrl"
    )
    commit = require_data_string(version_obj, "commit", ctx)
    if not COMMIT_RE.match(commit):
        raise MarketValidationError(f"{ctx}: 'commit' must be 40 or 64 lowercase hex chars")

    revoked, reason = validate_revocation(version_obj, ctx)
    out: dict[str, Any] = {
        "version": version,
        "versionCode": version_code,
        "apiLevel": api_level,
        "sha256": sha256,
        "signerFingerprint": signer,
        "mirrors": clean_mirrors,
        "reviewSummary": review_summary,
        "repositoryUrl": repo_url,
        "commit": commit,
        "revoked": revoked,
    }
    if revoked and reason is not None:
        out["revokedReason"] = reason
    return out


def validate_meta(meta_obj: dict[str, Any], ctx: str) -> dict[str, Any]:
    require_allowed_keys(meta_obj, META_KEYS, ctx)
    plugin_id = validate_plugin_id(require_data_string(meta_obj, "id", ctx), ctx)
    plugin_type = require_data_string(meta_obj, "type", ctx)
    if plugin_type not in VALID_TYPES:
        raise MarketValidationError(f"{ctx}: invalid 'type': {plugin_type}")
    name = require_data_string(meta_obj, "name", ctx)
    summary = require_data_string(meta_obj, "summary", ctx)
    author = require_data_string(meta_obj, "author", ctx)
    repo_url = validate_market_url(
        require_data_string(meta_obj, "repositoryUrl", ctx), f"{ctx}.repositoryUrl"
    )
    report_url = validate_market_url(
        require_data_string(meta_obj, "reportUrl", ctx), f"{ctx}.reportUrl"
    )
    revoked, reason = validate_revocation(meta_obj, ctx)
    out: dict[str, Any] = {
        "id": plugin_id,
        "type": plugin_type,
        "name": name,
        "summary": summary,
        "author": author,
        "repositoryUrl": repo_url,
        "reportUrl": report_url,
        "revoked": revoked,
    }
    if revoked and reason is not None:
        out["revokedReason"] = reason
    return out


def validate_index_bytes(raw: bytes) -> dict[str, Any]:
    obj = loads_strict_json(raw, max_bytes=MARKET_INDEX_MAX_BYTES)
    require_allowed_keys(obj, TOP_LEVEL_KEYS, "index")
    schema = require_int(obj, "schema", "index")
    if schema != 1:
        raise MarketValidationError(f"index: unsupported schema {schema}")
    generated = require_int(obj, "generatedAtEpochMs", "index")
    expires = require_int(obj, "expiresAtEpochMs", "index")
    if generated < 0 or expires <= generated:
        raise MarketValidationError("index: invalid generatedAtEpochMs / expiresAtEpochMs")
    review_model = require_data_string(obj, "reviewModel", "index")
    if review_model not in VALID_REVIEW_MODELS:
        raise MarketValidationError(f"index: unknown reviewModel '{review_model}'")

    entries = obj.get("entries")
    if not isinstance(entries, list) or len(entries) > 4096:
        raise MarketValidationError("index: 'entries' must be an array (<= 4096)")

    seen_ids: set[str] = set()
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise MarketValidationError(f"entries[{idx}] must be an object")
        ctx = f"entries[{idx}]"
        require_allowed_keys(entry, ENTRY_KEYS, ctx)
        meta_part = {k: v for k, v in entry.items() if k != "versions"}
        meta = validate_meta(meta_part, ctx)
        if meta["id"] in seen_ids:
            raise MarketValidationError(f"Duplicate plugin id: {meta['id']}")
        seen_ids.add(meta["id"])

        versions = entry.get("versions")
        if not isinstance(versions, list) or not (1 <= len(versions) <= 256):
            raise MarketValidationError(f"{ctx}: 'versions' must be an array of 1..256 items")
        seen_codes: set[int] = set()
        for v_idx, v_obj in enumerate(versions):
            if not isinstance(v_obj, dict):
                raise MarketValidationError(f"{ctx}.versions[{v_idx}] must be an object")
            v = validate_version(v_obj, meta["type"], f"{ctx}.versions[{v_idx}]")
            if v["versionCode"] in seen_codes:
                raise MarketValidationError(
                    f"{ctx}: duplicate versionCode {v['versionCode']}"
                )
            seen_codes.add(v["versionCode"])

    return obj
