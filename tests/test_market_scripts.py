#!/usr/bin/env python3
"""Unit tests verifying byte-level compliance with Theta's MarketIndex.kt contract."""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from build_index import build_index
from market_schema import (
    CODE_PACKAGE_MAX_BYTES,
    DATA_PACKAGE_MAX_BYTES,
    ED25519_SIG_LEN,
    ED25519_SPKI_DER_LEN,
    SCRIPT_PACKAGE_MAX_BYTES,
    MarketValidationError,
    validate_index_bytes,
    validate_meta,
    validate_version,
)
from sign_index import sign_index_file
from validate_pr import validate_repository, verify_package_with_scanner
from verify_index import verify_index_files


def _gen_ed25519_keypair(dir_path: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path]:
    priv = dir_path / "test.priv.pem"
    pub_der = dir_path / "official-v1.pub.der"
    pub_pem = dir_path / "official-v1.pub.pem"
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["openssl", "pkey", "-in", str(priv), "-pubout", "-outform", "DER", "-out", str(pub_der)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["openssl", "pkey", "-in", str(priv), "-pubout", "-outform", "PEM", "-out", str(pub_pem)],
        check=True,
        capture_output=True,
    )
    return priv, pub_der, pub_pem


def _write_json(path: pathlib.Path, obj: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")


def _scaffold_repo(root: pathlib.Path, *, prefixes: list[str] | None = None) -> None:
    _write_json(
        root / "config" / "market.json",
        {
            "schema": 1,
            "reviewModel": "single_maintainer",
            "validityDays": 14,
            "pagesBaseUrl": "https://bytejuno.github.io/theta-plugins",
        },
    )
    _write_json(
        root / "config" / "trusted-mirrors.json",
        {"packageMirrorPrefixes": prefixes or []},
    )
    (root / "keys").mkdir(parents=True, exist_ok=True)
    (root / "plugins").mkdir(parents=True, exist_ok=True)


def _plugin_fixture(plugin_type: str) -> tuple[dict, dict]:
    meta = {
        "id": f"com.example.{plugin_type}",
        "type": plugin_type,
        "name": "Example Plugin",
        "summary": "API Level 2 plugin.",
        "author": "Example",
        "repositoryUrl": "https://github.com/example/plugin",
        "reportUrl": "https://github.com/example/plugin/issues",
        "revoked": False,
    }
    ext = "zip" if plugin_type in {"data", "script"} else "apk"
    version = {
        "version": "1.0.0",
        "versionCode": 1,
        "apiLevel": 2,
        "sha256": "a" * 64,
        "signerFingerprint": "b" * 64 if plugin_type in {"code", "hook"} else None,
        "mirrors": [f"https://github.com/example/plugin/releases/download/v1/plugin.{ext}"],
        "reviewSummary": "reviewed_source",
        "repositoryUrl": meta["repositoryUrl"],
        "commit": "c" * 40,
        "revoked": False,
    }
    return meta, version


def _write_plugin(root: pathlib.Path, meta: dict, version: dict) -> None:
    plugin_dir = root / "plugins" / meta["id"]
    _write_json(plugin_dir / "meta.json", meta)
    _write_json(plugin_dir / "versions" / f"{version['versionCode']}.json", version)


def _scanner_report(entry: dict, version: dict, **overrides) -> dict:
    signer = version["signerFingerprint"]
    return {
        "schema": 1,
        "accepted": True,
        "pluginId": entry["id"],
        "type": entry["type"],
        "sha256": version["sha256"],
        "signerSha256": [] if signer is None else [signer],
        "permissions": [],
        "endpoints": [],
        **overrides,
    }


class TestMarketIndexScripts(unittest.TestCase):
    def test_empty_repository_builds_valid_index(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            _scaffold_repo(root)
            now = 1_764_660_000_000
            raw = build_index(root, now_ms=now)
            parsed = validate_index_bytes(raw)
            self.assertEqual(parsed["schema"], 1)
            self.assertEqual(parsed["entries"], [])
            self.assertEqual(parsed["generatedAtEpochMs"], now)
            self.assertEqual(parsed["expiresAtEpochMs"], now + 14 * 86_400 * 1000)

    def test_monotonic_generated_timestamp_prevents_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            _scaffold_repo(root)
            raw = build_index(root, now_ms=1_700_000_000_000, prev_generated_ms=1_750_000_000_000)
            parsed = validate_index_bytes(raw)
            self.assertEqual(parsed["generatedAtEpochMs"], 1_750_000_000_001)

    def test_data_and_code_plugins_sign_verify_and_tamper_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            _scaffold_repo(root)
            priv, pub_der, _ = _gen_ed25519_keypair(root / "keys")
            self.assertEqual(len(pub_der.read_bytes()), ED25519_SPKI_DER_LEN)

            # Data plugin
            _write_json(
                root / "plugins" / "io.github.bytejuno.themes.official" / "meta.json",
                {
                    "id": "io.github.bytejuno.themes.official",
                    "type": "data",
                    "name": "Theta Official Themes",
                    "summary": "Warm Paper, Emerald Mist, and Midnight Ink.",
                    "author": "ByteJuno",
                    "repositoryUrl": "https://github.com/ByteJuno/Theta",
                    "reportUrl": "https://github.com/ByteJuno/Theta/issues",
                    "revoked": False,
                },
            )
            _write_json(
                root / "plugins" / "io.github.bytejuno.themes.official" / "versions" / "1.json",
                {
                    "version": "1.0.0",
                    "versionCode": 1,
                    "apiLevel": 1,
                    "sha256": "a" * 64,
                    "signerFingerprint": None,
                    "mirrors": [
                        "https://github.com/ByteJuno/Theta/releases/download/v1/official-themes.zip"
                    ],
                    "reviewSummary": "reviewed_source",
                    "repositoryUrl": "https://github.com/ByteJuno/Theta",
                    "commit": "b" * 40,
                    "revoked": False,
                },
            )

            # Code plugin with one revoked version and one active version
            _write_json(
                root / "plugins" / "com.example.demo" / "meta.json",
                {
                    "id": "com.example.demo",
                    "type": "code",
                    "name": "Demo Code Plugin",
                    "summary": "Example signed code plugin.",
                    "author": "Example",
                    "repositoryUrl": "https://github.com/example/demo",
                    "reportUrl": "https://github.com/example/demo/issues",
                    "revoked": False,
                },
            )
            _write_json(
                root / "plugins" / "com.example.demo" / "versions" / "1.json",
                {
                    "version": "0.1.0",
                    "versionCode": 1,
                    "apiLevel": 1,
                    "sha256": "1" * 64,
                    "signerFingerprint": "2" * 64,
                    "mirrors": ["https://github.com/example/demo/releases/download/v0.1.0/demo.apk"],
                    "reviewSummary": "reviewed_source",
                    "repositoryUrl": "https://github.com/example/demo",
                    "commit": "3" * 40,
                    "revoked": True,
                    "revokedReason": "Critical bug fixed in 0.2.0",
                },
            )
            _write_json(
                root / "plugins" / "com.example.demo" / "versions" / "2.json",
                {
                    "version": "0.2.0",
                    "versionCode": 2,
                    "apiLevel": 1,
                    "sha256": "4" * 64,
                    "signerFingerprint": "2" * 64,
                    "mirrors": ["https://github.com/example/demo/releases/download/v0.2.0/demo.apk"],
                    "reviewSummary": "reviewed_source",
                    "repositoryUrl": "https://github.com/example/demo",
                    "commit": "5" * 40,
                    "revoked": False,
                },
            )

            now = 1_764_660_000_000
            idx_path = root / "dist" / "v1" / "index.json"
            sig_path = root / "dist" / "v1" / "index.json.sig"
            idx_path.parent.mkdir(parents=True, exist_ok=True)
            idx_path.write_bytes(build_index(root, now_ms=now))

            sig = sign_index_file(
                idx_path, sig_path, key_file=priv, keys_dir=root / "keys"
            )
            self.assertEqual(len(sig), ED25519_SIG_LEN)

            info = verify_index_files(idx_path, sig_path, root / "keys", now_ms=now + 1000)
            self.assertEqual(info["entries"], 2)
            self.assertEqual(info["matchedKey"], "official-v1.pub.der")

            # Expired index fails closed
            with self.assertRaises(MarketValidationError):
                verify_index_files(
                    idx_path, sig_path, root / "keys", now_ms=now + 15 * 86_400 * 1000
                )

            # Tampered index fails closed
            tampered = idx_path.read_bytes().replace(b"Demo Code Plugin", b"Evil Code Plugin")
            idx_path.write_bytes(tampered)
            with self.assertRaises(MarketValidationError):
                verify_index_files(idx_path, sig_path, root / "keys", now_ms=now + 1000)

            # Remove temp key before running repository validation
            priv.unlink()
            parsed, _ = validate_repository(root, require_keys=True)
            self.assertEqual(
                [e["id"] for e in parsed["entries"]],
                ["com.example.demo", "io.github.bytejuno.themes.official"],
            )

    def test_strict_schema_rejects_bad_revoked_reason_dup_keys_and_http_mirrors(self) -> None:
        # Duplicate JSON key rejected
        dup_json = b'{"schema":1,"schema":1,"generatedAtEpochMs":1,"expiresAtEpochMs":2,"reviewModel":"single_maintainer","entries":[]}'
        with self.assertRaises(MarketValidationError):
            validate_index_bytes(dup_json)

        # revokedReason: null when revoked=false rejected (matches MarketIndex.kt:144!)
        bad_revoked = json.dumps(
            {
                "schema": 1,
                "generatedAtEpochMs": 1,
                "expiresAtEpochMs": 2,
                "reviewModel": "single_maintainer",
                "entries": [
                    {
                        "id": "com.example.bad",
                        "type": "data",
                        "name": "Bad",
                        "summary": "Bad",
                        "author": "A",
                        "repositoryUrl": "https://github.com/a/b",
                        "reportUrl": "https://github.com/a/b/issues",
                        "revoked": False,
                        "revokedReason": None,
                        "versions": [
                            {
                                "version": "1.0.0",
                                "versionCode": 1,
                                "apiLevel": 1,
                                "sha256": "a" * 64,
                                "signerFingerprint": None,
                                "mirrors": ["https://github.com/a/b/releases/download/v1/p.zip"],
                                "reviewSummary": "reviewed_source",
                                "repositoryUrl": "https://github.com/a/b",
                                "commit": "b" * 40,
                                "revoked": False,
                            }
                        ],
                    }
                ],
            }
        ).encode("utf-8")
        with self.assertRaises(MarketValidationError):
            validate_index_bytes(bad_revoked)

        # HTTP mirror rejected
        bad_http = bad_revoked.replace(b'"revokedReason": null, ', b"").replace(
            b"https://github.com/a/b/releases", b"http://github.com/a/b/releases"
        )
        with self.assertRaises(MarketValidationError):
            validate_index_bytes(bad_http)

    def test_plugin_types_and_signer_schema(self) -> None:
        for plugin_type in ("data", "script", "code", "hook"):
            meta, version = _plugin_fixture(plugin_type)
            with self.subTest(plugin_type=plugin_type):
                self.assertEqual(validate_meta(meta, "meta")["type"], plugin_type)
            for signer in (None, "b" * 64, "B" * 64, "b" * 63, "b" * 65,
                           "g" * 64, "b" * 64 + "\n", "", 123, [], False):
                valid = (
                    signer is None and plugin_type in {"data", "script", "hook"}
                ) or (signer == "b" * 64 and plugin_type in {"code", "hook"})
                candidate = dict(version, signerFingerprint=signer)
                with self.subTest(plugin_type=plugin_type, signer=signer):
                    if valid:
                        parsed = validate_version(candidate, plugin_type, "version")
                        self.assertEqual(parsed["signerFingerprint"], signer)
                    else:
                        with self.assertRaises(MarketValidationError):
                            validate_version(candidate, plugin_type, "version")

        with self.assertRaises(MarketValidationError):
            validate_meta(dict(meta, type="unknown"), "meta")

    def test_api_levels_one_and_two_preserve_positive_integer_validation(self) -> None:
        for plugin_type in ("data", "script", "code", "hook"):
            _, version = _plugin_fixture(plugin_type)
            # The market index keeps accepting future positive Int API levels.
            for api_level in (1, 2, 3, 2_147_483_647):
                with self.subTest(plugin_type=plugin_type, api_level=api_level):
                    parsed = validate_version(dict(version, apiLevel=api_level), plugin_type, "version")
                    self.assertEqual(parsed["apiLevel"], api_level)
            for api_level in (0, -1, True, False, "2", 2.0, None, 2_147_483_648):
                with self.subTest(plugin_type=plugin_type, api_level=api_level):
                    with self.assertRaises(MarketValidationError):
                        validate_version(dict(version, apiLevel=api_level), plugin_type, "version")

    def test_script_and_hook_index_build_mirrors_sign_and_verify(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            prefix = "https://mirror.example.com/theta"
            _scaffold_repo(root, prefixes=[prefix])
            priv, _, _ = _gen_ed25519_keypair(root / "keys")
            fixtures = [_plugin_fixture(t) for t in ("script", "hook", "data", "code")]
            hook_meta, hook_version = _plugin_fixture("hook")
            fixtures.append((dict(hook_meta, id="com.example.unsignedhook"),
                             dict(hook_version, signerFingerprint=None)))
            for meta, version in fixtures:
                _write_plugin(root, meta, dict(version, version="2.0.0", versionCode=10))
                _write_plugin(root, meta, dict(version, versionCode=2))

            now = 1_764_660_000_000
            raw = build_index(root, now_ms=now)
            self.assertEqual(raw, build_index(root, now_ms=now))
            parsed = validate_index_bytes(raw)
            self.assertEqual([e["id"] for e in parsed["entries"]],
                             sorted(meta["id"] for meta, _ in fixtures))
            for entry in parsed["entries"]:
                self.assertEqual([v["versionCode"] for v in entry["versions"]], [2, 10])
                ext = "zip" if entry["type"] in {"data", "script"} else "apk"
                expected = next(v for m, v in fixtures if m["id"] == entry["id"])
                for version in entry["versions"]:
                    self.assertEqual(version["apiLevel"], 2)
                    self.assertEqual(version["signerFingerprint"], expected["signerFingerprint"])
                    self.assertEqual(version["mirrors"], [
                        f"{prefix}/packages/{entry['id']}/{version['versionCode']}/{'a' * 16}.{ext}",
                        *expected["mirrors"],
                    ])

            idx_path, sig_path = root / "index.json", root / "index.json.sig"
            idx_path.write_bytes(raw)
            signature = sign_index_file(idx_path, sig_path, key_file=priv, keys_dir=root / "keys")
            self.assertEqual(len(signature), ED25519_SIG_LEN)
            info = verify_index_files(idx_path, sig_path, root / "keys", now_ms=now + 1000)
            self.assertEqual(info["entries"], 5)

    def test_script_index_rejects_apk_signer(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            _scaffold_repo(root)
            meta, version = _plugin_fixture("script")
            _write_plugin(root, meta, version)
            parsed = validate_index_bytes(build_index(root))
            parsed["entries"][0]["versions"][0]["signerFingerprint"] = "b" * 64
            with self.assertRaises(MarketValidationError):
                validate_index_bytes(json.dumps(parsed).encode("utf-8"))
            _write_plugin(root, meta, dict(version, signerFingerprint="b" * 64))
            with self.assertRaises(MarketValidationError):
                build_index(root)

    def test_scanner_accepts_exact_types_and_signers(self) -> None:
        cases = (
            ("data", None, "data"), ("script", None, "script"),
            ("code", "b" * 64, "code"), ("code", "b" * 64, "dex"),
            ("hook", "b" * 64, "hook"), ("hook", None, "hook"),
        )
        for plugin_type, signer, scanner_type in cases:
            entry, version = _plugin_fixture(plugin_type)
            version["signerFingerprint"] = signer
            expected = _scanner_report(entry, version, type=scanner_type)
            proc = subprocess.CompletedProcess([], 0, json.dumps(expected), "")
            with self.subTest(plugin_type=plugin_type, signer=signer, scanner_type=scanner_type):
                with patch("validate_pr.subprocess.run", return_value=proc) as run:
                    report = verify_package_with_scanner(
                        pathlib.Path("scanner"), pathlib.Path("package"), entry, version
                    )
                    self.assertEqual(report, expected)
                    run.assert_called_once_with(
                        ["scanner", "package"], capture_output=True, text=True,
                        check=False, timeout=180,
                    )

    def test_scanner_rejects_type_and_signer_mismatches(self) -> None:
        cases = (("data", None), ("script", None), ("code", "b" * 64),
                 ("hook", "b" * 64), ("hook", None))
        for plugin_type, signer in cases:
            entry, version = _plugin_fixture(plugin_type)
            version["signerFingerprint"] = signer
            expected_signers = [] if signer is None else [signer]
            allowed_types = {"code", "dex"} if plugin_type == "code" else {plugin_type}
            overrides = [
                {"type": t} for t in ("data", "script", "code", "dex", "hook", None, "unknown")
                if t not in allowed_types
            ] + [
                {"signerSha256": s} for s in (None, "", "b" * 64, [], [None],
                                               ["b" * 64], ["c" * 64], ["b" * 64] * 2)
                if s != expected_signers
            ]
            for override in overrides:
                report = _scanner_report(entry, version, **override)
                proc = subprocess.CompletedProcess([], 0, json.dumps(report), "")
                with self.subTest(plugin_type=plugin_type, signer=signer, override=override):
                    with patch("validate_pr.subprocess.run", return_value=proc):
                        with self.assertRaises(MarketValidationError):
                            verify_package_with_scanner(
                                pathlib.Path("scanner"), pathlib.Path("package"), entry, version
                            )

    def test_scanner_verification_checks_exact_report_fields(self) -> None:
        for plugin_type in ("data", "script", "code", "hook"):
            entry, version = _plugin_fixture(plugin_type)
            for override in ({"schema": 2}, {"accepted": False}, {"pluginId": "com.wrong.id"},
                             {"sha256": "c" * 64}, {"signerSha256": None}):
                report = _scanner_report(entry, version, **override)
                proc = subprocess.CompletedProcess([], 0, json.dumps(report), "")
                with self.subTest(plugin_type=plugin_type, override=override):
                    with patch("validate_pr.subprocess.run", return_value=proc):
                        with self.assertRaises(MarketValidationError):
                            verify_package_with_scanner(
                                pathlib.Path("scanner"), pathlib.Path("package"), entry, version
                            )
            proc = subprocess.CompletedProcess([], 1, json.dumps(_scanner_report(entry, version)), "")
            with self.subTest(plugin_type=plugin_type, returncode=1):
                with patch("validate_pr.subprocess.run", return_value=proc):
                    with self.assertRaises(MarketValidationError):
                        verify_package_with_scanner(
                            pathlib.Path("scanner"), pathlib.Path("package"), entry, version
                        )

    def test_package_download_limits_extensions_and_sha_before_scan(self) -> None:
        self.assertEqual(DATA_PACKAGE_MAX_BYTES, 16 * 1024 * 1024)
        self.assertEqual(SCRIPT_PACKAGE_MAX_BYTES, 16 * 1024 * 1024)
        self.assertEqual(CODE_PACKAGE_MAX_BYTES, 64 * 1024 * 1024)
        for plugin_type, limit, ext in (("data", DATA_PACKAGE_MAX_BYTES, ".zip"),
                                        ("script", SCRIPT_PACKAGE_MAX_BYTES, ".zip"),
                                        ("code", CODE_PACKAGE_MAX_BYTES, ".apk"),
                                        ("hook", CODE_PACKAGE_MAX_BYTES, ".apk")):
            with self.subTest(plugin_type=plugin_type), tempfile.TemporaryDirectory() as td:
                root = pathlib.Path(td)
                _scaffold_repo(root)
                entry, version = _plugin_fixture(plugin_type)
                _write_plugin(root, entry, version)
                scanner = pathlib.Path("scanner")
                with patch("validate_pr.download_https_bounded", return_value=version["sha256"]) as download:
                    with patch("validate_pr.verify_package_with_scanner", return_value={}) as scan:
                        _, lines = validate_repository(root, fetch_packages=True, scanner_bin=scanner)
                        download.assert_called_once()
                        url, dest, max_bytes = download.call_args.args
                        self.assertEqual(url, version["mirrors"][0])
                        self.assertEqual(dest.suffix, ext)
                        self.assertEqual(max_bytes, limit)
                        scan.assert_called_once()
                        self.assertEqual(scan.call_args.args[:2], (scanner, dest))
                        self.assertIn("- Packages verified: **1**", lines)
                with patch("validate_pr.download_https_bounded", return_value="c" * 64):
                    with patch("validate_pr.verify_package_with_scanner") as scan:
                        with self.assertRaisesRegex(MarketValidationError, "SHA-256 mismatch"):
                            validate_repository(root, fetch_packages=True, scanner_bin=scanner)
                        scan.assert_not_called()

    def test_actual_repo_validates_cleanly(self) -> None:
        parsed, _ = validate_repository(REPO_ROOT, require_keys=False)
        self.assertEqual(parsed["schema"], 1)


if __name__ == "__main__":
    unittest.main()
