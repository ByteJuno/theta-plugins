#!/usr/bin/env python3
"""Unit tests verifying byte-level compliance with Theta's MarketIndex.kt contract."""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from build_index import build_index
from market_schema import (
    ED25519_SIG_LEN,
    ED25519_SPKI_DER_LEN,
    MarketValidationError,
    validate_index_bytes,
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

    def test_scanner_verification_checks_exact_report_fields(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            fake_scanner = d / "fake-scanner"
            fake_pkg = d / "pkg.apk"
            fake_pkg.write_bytes(b"apk")
            entry = {"id": "com.example.app", "type": "code"}
            version = {
                "versionCode": 2,
                "sha256": "a" * 64,
                "signerFingerprint": "b" * 64,
            }
            fake_scanner.write_text(
                "#!/bin/sh\n"
                'printf \'{"schema":1,"accepted":true,"sha256":"' + "a" * 64 + '","type":"code",'
                '"pluginId":"com.example.app","signerSha256":["' + "b" * 64 + '"],'
                '"permissions":[],"endpoints":[]}\'\n',
                encoding="utf-8",
            )
            os.chmod(fake_scanner, 0o755)
            report = verify_package_with_scanner(fake_scanner, fake_pkg, entry, version)
            self.assertTrue(report["accepted"])

            # Real plugin-scanner emits "dex" for market "code" plugins
            fake_dex_scanner = d / "fake-dex-scanner"
            fake_dex_scanner.write_text(
                "#!/bin/sh\n"
                'printf \'{"schema":1,"accepted":true,"sha256":"' + "a" * 64 + '","type":"dex",'
                '"pluginId":"com.example.app","signerSha256":["' + "b" * 64 + '"],'
                '"permissions":[],"endpoints":[]}\'\n',
                encoding="utf-8",
            )
            os.chmod(fake_dex_scanner, 0o755)
            dex_report = verify_package_with_scanner(fake_dex_scanner, fake_pkg, entry, version)
            self.assertTrue(dex_report["accepted"])

            # Signer mismatch fails closed
            bad_version = dict(version, signerFingerprint="c" * 64)
            with self.assertRaises(MarketValidationError):
                verify_package_with_scanner(fake_scanner, fake_pkg, entry, bad_version)

    def test_actual_repo_validates_cleanly(self) -> None:
        parsed, _ = validate_repository(REPO_ROOT, require_keys=False)
        self.assertEqual(parsed["schema"], 1)


if __name__ == "__main__":
    unittest.main()
