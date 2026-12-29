#!/usr/bin/env python3
"""Tests for build_stats.py, build_web.py, and issue_to_pr.py."""
from __future__ import annotations

import hashlib
import json
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from build_stats import (
    build_stats,
    parse_github_release_asset,
    parse_github_repo,
    validate_stats_bytes,
)
from build_web import render_web_html
from issue_to_pr import parse_issue_form_body, process_submission
from market_schema import MarketValidationError


def _write_json(path: pathlib.Path, obj: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")


def _scaffold_repo(root: pathlib.Path) -> None:
    _write_json(
        root / "config" / "market.json",
        {
            "schema": 1,
            "reviewModel": "single_maintainer",
            "validityDays": 14,
            "pagesBaseUrl": "https://bytejuno.github.io/theta-plugins",
            "thetaRepo": "ByteJuno/Theta",
        },
    )
    _write_json(
        root / "config" / "trusted-mirrors.json",
        {"packageMirrorPrefixes": []},
    )
    (root / "keys").mkdir(parents=True, exist_ok=True)
    (root / "plugins").mkdir(parents=True, exist_ok=True)


def _make_zip(path: pathlib.Path, files: dict[str, bytes]) -> str:
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return hashlib.sha256(path.read_bytes()).hexdigest()


class BuildStatsTest(unittest.TestCase):
    def test_optional_local_icons(self) -> None:
        pid = "io.github.bytejuno.theta.plugin.hapi"
        index = {"entries": [{"id": pid}]}
        with tempfile.TemporaryDirectory() as work:
            root = pathlib.Path(work)
            path = root / "plugins" / pid / "icon.png"
            path.parent.mkdir(parents=True)
            def stats():
                raw = build_stats(index, offline=True, repo_root=root)
                return validate_stats_bytes(raw)["plugins"][pid]
            self.assertNotIn("iconBase64", stats())
            png = (REPO_ROOT / "plugins" / pid / "icon.png").read_bytes()
            path.write_bytes(png)
            self.assertTrue(stats()["iconBase64"].startswith("iVBOR"))
            for bad in (b"invalid", png + bytes(12288), png[:16] + (513).to_bytes(4, "big") + png[20:]):
                path.write_bytes(bad)
                self.assertNotIn("iconBase64", stats())
            path.unlink()
            path.with_suffix(".webp").write_bytes(bytes.fromhex(
                "524946461e000000574542505650384c110000002f0000000007d0fffeff5740101000000000"
            ))
            self.assertTrue(stats()["iconBase64"].startswith("UklG"))

    def test_url_parsers(self) -> None:
        self.assertEqual(
            parse_github_release_asset(
                "https://github.com/Alice/MyPlugin/releases/download/v1.0%2Balpha/my%20plugin.apk"
            ),
            ("Alice", "MyPlugin", "v1.0+alpha", "my plugin.apk"),
        )
        self.assertIsNone(
            parse_github_release_asset("https://cdn.example.com/plugin.apk")
        )
        self.assertEqual(
            parse_github_repo("https://github.com/Alice/MyPlugin.git"),
            ("Alice", "MyPlugin"),
        )
        self.assertEqual(
            parse_github_repo("https://github.com/Alice/MyPlugin/"),
            ("Alice", "MyPlugin"),
        )

    def test_aggregates_downloads_stars_and_shared_repo_exclusion(self) -> None:
        index_obj = {
            "schema": 1,
            "generatedAtEpochMs": 1_700_000_000_000,
            "expiresAtEpochMs": 1_700_500_000_000,
            "reviewModel": "single_maintainer",
            "entries": [
                {
                    "id": "io.github.bytejuno.official",
                    "type": "code",
                    "name": "Official Plugin",
                    "summary": "Shared repo",
                    "author": "ByteJuno",
                    "repositoryUrl": "https://github.com/ByteJuno/theta-plugins",
                    "reportUrl": "https://github.com/ByteJuno/theta-plugins/issues",
                    "revoked": False,
                    "versions": [
                        {
                            "version": "1.0.0",
                            "versionCode": 1,
                            "apiLevel": 2,
                            "sha256": "a" * 64,
                            "signerFingerprint": "b" * 64,
                            "mirrors": [
                                "https://github.com/ByteJuno/theta-plugins/releases/download/off-v1/off-1.apk",
                                "https://github.com/ByteJuno/theta-plugins/releases/download/off-v1/off-1.apk",
                            ],
                            "reviewSummary": "reviewed_source",
                            "repositoryUrl": "https://github.com/ByteJuno/theta-plugins",
                            "commit": "c" * 40,
                            "revoked": False,
                        },
                        {
                            "version": "1.1.0",
                            "versionCode": 2,
                            "apiLevel": 2,
                            "sha256": "d" * 64,
                            "signerFingerprint": "b" * 64,
                            "mirrors": [
                                "https://github.com/ByteJuno/theta-plugins/releases/download/off-v2/off-2.apk",
                            ],
                            "reviewSummary": "reviewed_source",
                            "repositoryUrl": "https://github.com/ByteJuno/theta-plugins",
                            "commit": "e" * 40,
                            "revoked": False,
                        },
                    ],
                },
                {
                    "id": "io.github.alice.solo",
                    "type": "data",
                    "name": "Solo Pack",
                    "summary": "Independent repo",
                    "author": "Alice",
                    "repositoryUrl": "https://github.com/alice/solo-pack",
                    "reportUrl": "https://github.com/alice/solo-pack/issues",
                    "revoked": False,
                    "versions": [
                        {
                            "version": "2.0.0",
                            "versionCode": 5,
                            "apiLevel": 1,
                            "sha256": "f" * 64,
                            "signerFingerprint": None,
                            "mirrors": [
                                "https://github.com/alice/solo-pack/releases/download/v2.0%2B1/solo.zip",
                            ],
                            "reviewSummary": "reviewed_source",
                            "repositoryUrl": "https://github.com/alice/solo-pack",
                            "commit": "1" * 40,
                            "revoked": False,
                        }
                    ],
                },
            ],
        }
        calls: list[str] = []

        def fake_fetch(url: str, token: str | None):
            calls.append(url)
            if url.endswith("/releases/tags/off-v1"):
                return {
                    "published_at": "2026-12-01T00:00:00Z",
                    "assets": [{"name": "off-1.apk", "download_count": 40}],
                }
            if url.endswith("/releases/tags/off-v2"):
                return {
                    "published_at": "2026-12-20T00:00:00Z",
                    "assets": [{"name": "off-2.apk", "download_count": 60}],
                }
            if url.endswith("/releases/tags/v2.0%2B1"):
                return {
                    "published_at": "2026-12-10T12:00:00Z",
                    "assets": [{"name": "solo.zip", "download_count": 15}],
                }
            if url == "https://api.github.com/repos/alice/solo-pack":
                return {"stargazers_count": 42}
            raise AssertionError(f"Unexpected API call: {url}")

        raw = build_stats(
            index_obj,
            now_ms=1_798_000_000_000,
            shared_repos={"bytejuno/theta", "bytejuno/theta-plugins"},
            fetch_json=fake_fetch,
        )
        parsed = validate_stats_bytes(raw)
        official = parsed["plugins"]["io.github.bytejuno.official"]
        self.assertEqual(official["downloads"], 100)
        self.assertIsNone(official["stars"])
        self.assertEqual(official["versions"]["1"]["downloads"], 40)
        self.assertEqual(official["versions"]["2"]["downloads"], 60)
        self.assertGreater(
            official["latestPublishedAtEpochMs"],
            official["versions"]["1"]["publishedAtEpochMs"],
        )

        solo = parsed["plugins"]["io.github.alice.solo"]
        self.assertEqual(solo["downloads"], 15)
        self.assertEqual(solo["stars"], 42)
        self.assertNotIn("https://api.github.com/repos/ByteJuno/theta-plugins", calls)

    def test_api_failure_falls_back_to_previous_stats(self) -> None:
        index_obj = {
            "schema": 1,
            "generatedAtEpochMs": 1_700_000_000_000,
            "expiresAtEpochMs": 1_700_500_000_000,
            "reviewModel": "single_maintainer",
            "entries": [
                {
                    "id": "io.github.alice.flaky",
                    "type": "data",
                    "name": "Flaky",
                    "summary": "Fallback test",
                    "author": "Alice",
                    "repositoryUrl": "https://github.com/alice/flaky",
                    "reportUrl": "https://github.com/alice/flaky/issues",
                    "revoked": False,
                    "versions": [
                        {
                            "version": "1.0.0",
                            "versionCode": 1,
                            "apiLevel": 1,
                            "sha256": "a" * 64,
                            "signerFingerprint": None,
                            "mirrors": ["https://github.com/alice/flaky/releases/download/v1/flaky.zip"],
                            "reviewSummary": "reviewed_source",
                            "repositoryUrl": "https://github.com/alice/flaky",
                            "commit": "c" * 40,
                            "revoked": False,
                        }
                    ],
                }
            ],
        }
        prev = {
            "io.github.alice.flaky": {
                "downloads": 88,
                "stars": 12,
                "latestPublishedAtEpochMs": 1_700_000_000_000,
                "versions": {
                    "1": {"downloads": 88, "publishedAtEpochMs": 1_700_000_000_000}
                },
            }
        }

        def boom(url: str, token: str | None):
            raise RuntimeError("HTTP 429")

        raw = build_stats(index_obj, now_ms=1_798_000_000_000, prev_plugins=prev, fetch_json=boom)
        parsed = validate_stats_bytes(raw)
        flaky = parsed["plugins"]["io.github.alice.flaky"]
        self.assertEqual(flaky["downloads"], 88)
        self.assertEqual(flaky["stars"], 12)


class BuildWebTest(unittest.TestCase):
    def test_escapes_script_injection_and_omits_innerhtml(self) -> None:
        index_obj = {
            "schema": 1,
            "generatedAtEpochMs": 1_798_000_000_000,
            "expiresAtEpochMs": 1_799_000_000_000,
            "reviewModel": "single_maintainer",
            "entries": [
                {
                    "id": "io.github.alice.xss",
                    "type": "data",
                    "name": "Bad</script><script>alert(1)</script>",
                    "summary": "Safe summary & test > <",
                    "author": "Alice",
                    "repositoryUrl": "https://github.com/alice/xss",
                    "reportUrl": "https://github.com/alice/xss/issues",
                    "revoked": False,
                    "versions": [
                        {
                            "version": "1.0.0",
                            "versionCode": 1,
                            "apiLevel": 1,
                            "sha256": "a" * 64,
                            "signerFingerprint": None,
                            "mirrors": ["https://github.com/alice/xss/releases/download/v1/x.zip"],
                            "reviewSummary": "reviewed_source",
                            "repositoryUrl": "https://github.com/alice/xss",
                            "commit": "c" * 40,
                            "revoked": False,
                        }
                    ],
                }
            ],
        }
        stats_obj = {
            "schema": 1,
            "generatedAtEpochMs": 1_798_000_000_000,
            "plugins": {
                "io.github.alice.xss": {
                    "downloads": 1234,
                    "stars": 56,
                    "latestPublishedAtEpochMs": 1_798_000_000_000,
                    "versions": {
                        "1": {"downloads": 1234, "publishedAtEpochMs": 1_798_000_000_000}
                    },
                }
            },
        }
        html = render_web_html(index_obj, stats_obj)
        self.assertNotIn("Bad</script><script>alert(1)</script>", html)
        self.assertIn("\\u003c/script\\u003e\\u003cscript\\u003ealert(1)\\u003c/script\\u003e", html)
        self.assertNotIn("innerHTML", html)
        self.assertIn("io.github.alice.xss", html)
        self.assertIn("1234", html)


class IssueToPrTest(unittest.TestCase):
    def test_parse_issue_form_body(self) -> None:
        body = (
            "### Submission Kind / 提交类型\n\nnew (首次上架 / New plugin)\n\n"
            "### Plugin ID / 插件 ID\n\nio.github.alice.demo\n\n"
            "### Issue / Report URL / 问题反馈地址\n\n_No response_\n"
        )
        parsed = parse_issue_form_body(body)
        self.assertEqual(parsed["submission_kind"], "new (首次上架 / New plugin)")
        self.assertEqual(parsed["plugin_id"], "io.github.alice.demo")
        self.assertEqual(parsed["report_url"], "")

    def test_new_data_and_update_flow(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            _scaffold_repo(root)
            pkg1 = root / "tmp-v1.zip"
            sha1 = _make_zip(
                pkg1,
                {
                    "theta-plugin.json": json.dumps(
                        {
                            "schema": 1,
                            "id": "io.github.alice.demo",
                            "type": "data",
                            "version": "1.0.0",
                            "versionCode": 1,
                            "apiLevel": 1,
                        }
                    ).encode("utf-8")
                },
            )
            pkg2 = root / "tmp-v2.zip"
            sha2 = _make_zip(
                pkg2,
                {
                    "theta-plugin.json": json.dumps(
                        {
                            "schema": 1,
                            "id": "io.github.alice.demo",
                            "type": "data",
                            "version": "1.1.0",
                            "versionCode": 2,
                            "apiLevel": 2,
                        }
                    ).encode("utf-8")
                },
            )

            def fake_download_1(url: str, dest: pathlib.Path, limit: int) -> str:
                dest.write_bytes(pkg1.read_bytes())
                return sha1

            body_new = "\n".join(
                [
                    "### Submission Kind / 提交类型",
                    "new (首次上架 / New plugin)",
                    "### Plugin ID / 插件 ID",
                    "io.github.alice.demo",
                    "### Plugin Type / 插件类型",
                    "data (数据包：主题 / Skill / 人设 / MCP)",
                    "### Display Name / 显示名称",
                    "Alice Demo",
                    "### Summary / 简介",
                    "Demo declarative package.",
                    "### Author / 作者",
                    "Alice",
                    "### Package HTTPS URL / 安装包直链",
                    "https://github.com/alice/demo/releases/download/v1/demo-1.zip",
                    "### Source Repository URL / 源码仓库地址",
                    "https://github.com/alice/demo",
                    "### Source Commit SHA / 源码 Commit",
                    "a" * 40,
                ]
            )
            with patch("issue_to_pr.download_https_bounded", side_effect=fake_download_1):
                res = process_submission(
                    root, issue_number=12, issue_author="alice", issue_body=body_new
                )
            self.assertEqual(res["versionCode"], 1)
            self.assertEqual(res["sha256"], sha1)
            self.assertTrue((root / "plugins/io.github.alice.demo/meta.json").is_file())
            self.assertTrue((root / "plugins/io.github.alice.demo/versions/1.json").is_file())

            # Update existing plugin
            def fake_download_2(url: str, dest: pathlib.Path, limit: int) -> str:
                dest.write_bytes(pkg2.read_bytes())
                return sha2

            body_update = body_new.replace(
                "new (首次上架 / New plugin)", "update (发布新版本 / Update existing plugin)"
            ).replace("v1/demo-1.zip", "v2/demo-2.zip")
            with patch("issue_to_pr.download_https_bounded", side_effect=fake_download_2):
                res2 = process_submission(
                    root, issue_number=13, issue_author="alice", issue_body=body_update
                )
            self.assertEqual(res2["versionCode"], 2)
            self.assertEqual(res2["files"], ["plugins/io.github.alice.demo/versions/2.json"])

            # Duplicate versionCode must fail
            with patch("issue_to_pr.download_https_bounded", side_effect=fake_download_2):
                with self.assertRaises(MarketValidationError):
                    process_submission(
                        root, issue_number=14, issue_author="alice", issue_body=body_update
                    )

    def test_code_and_hook_with_scanner_report(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            _scaffold_repo(root)
            code_apk = root / "code.apk"
            code_sha = _make_zip(
                code_apk,
                {
                    "assets/theta-plugin.json": json.dumps(
                        {
                            "schema": 1,
                            "id": "io.github.alice.code",
                            "type": "dex",
                            "version": "0.1.0",
                            "versionCode": 3,
                            "apiLevel": 2,
                        }
                    ).encode("utf-8")
                },
            )
            signer = "9" * 64
            code_report = root / "code-report.json"
            _write_json(
                code_report,
                {
                    "schema": 1,
                    "accepted": True,
                    "pluginId": "io.github.alice.code",
                    "type": "dex",
                    "sha256": code_sha,
                    "signerSha256": [signer],
                },
            )
            body_code = "\n".join(
                [
                    "### Submission Kind / 提交类型",
                    "new",
                    "### Plugin ID / 插件 ID",
                    "io.github.alice.code",
                    "### Plugin Type / 插件类型",
                    "code",
                    "### Display Name / 显示名称",
                    "Code Demo",
                    "### Summary / 简介",
                    "Code plugin demo.",
                    "### Package HTTPS URL / 安装包直链",
                    "https://github.com/alice/code/releases/download/v0.1.0/code.apk",
                    "### Source Repository URL / 源码仓库地址",
                    "https://github.com/alice/code",
                    "### Source Commit SHA / 源码 Commit",
                    "b" * 40,
                ]
            )
            with patch(
                "issue_to_pr.download_https_bounded",
                side_effect=lambda url, dest, limit: (dest.write_bytes(code_apk.read_bytes()), code_sha)[1],
            ):
                res_code = process_submission(
                    root,
                    issue_number=21,
                    issue_author="alice",
                    issue_body=body_code,
                    scanner_report_file=code_report,
                )
            self.assertEqual(res_code["signerFingerprint"], signer)
            self.assertEqual(res_code["versionCode"], 3)

            hook_apk = root / "hook.apk"
            hook_sha = _make_zip(
                hook_apk,
                {
                    "assets/theta-hook.json": json.dumps(
                        {
                            "id": "io.github.alice.hook",
                            "version": 4,
                            "target": "com.example.target",
                            "entry": "io.github.alice.Hook",
                        }
                    ).encode("utf-8")
                },
            )
            hook_report = root / "hook-report.json"
            _write_json(
                hook_report,
                {
                    "schema": 1,
                    "accepted": True,
                    "pluginId": "io.github.alice.hook",
                    "type": "hook",
                    "sha256": hook_sha,
                    "signerSha256": [],
                },
            )
            body_hook = body_code.replace("io.github.alice.code", "io.github.alice.hook").replace(
                "### Plugin Type / 插件类型\ncode", "### Plugin Type / 插件类型\nhook"
            ).replace("code.apk", "hook.apk")
            with patch(
                "issue_to_pr.download_https_bounded",
                side_effect=lambda url, dest, limit: (dest.write_bytes(hook_apk.read_bytes()), hook_sha)[1],
            ):
                res_hook = process_submission(
                    root,
                    issue_number=22,
                    issue_author="alice",
                    issue_body=body_hook,
                    scanner_report_file=hook_report,
                )
            self.assertIsNone(res_hook["signerFingerprint"])
            self.assertEqual(res_hook["version"], "4")
            self.assertEqual(res_hook["versionCode"], 4)

    def test_optional_locales_validation_and_web_rendering(self) -> None:
        from validate_pr import validate_repository

        pid = "io.github.bytejuno.theta.plugin.hapi"
        index = {"schema": 1, "generatedAtEpochMs": 1, "expiresAtEpochMs": 2, "reviewModel": "single_maintainer", "entries": [{"id": pid, "type": "code", "name": "HAPI", "summary": "English fallback", "author": "ByteJuno", "repositoryUrl": "https://github.com/ByteJuno/theta-plugins", "reportUrl": "https://github.com/ByteJuno/theta-plugins/issues", "revoked": False, "versions": []}]}
        with tempfile.TemporaryDirectory() as work:
            root = pathlib.Path(work)
            _scaffold_repo(root)
            i18n = root / "plugins" / pid / "i18n.json"
            i18n.parent.mkdir(parents=True)
            _write_json(
                i18n,
                {
                    "ZH_CN": {"name": "HAPI 中文", "summary": "中文简介"},
                    "en": {"name": "HAPI EN", "summary": "English summary"},
                },
            )
            raw = build_stats(index, offline=True, repo_root=root)
            parsed = validate_stats_bytes(raw)
            self.assertEqual(parsed["plugins"][pid]["locales"]["zh-cn"]["name"], "HAPI 中文")
            self.assertEqual(parsed["plugins"][pid]["locales"]["en"]["summary"], "English summary")

            html = render_web_html(index, parsed)
            self.assertIn("resolveLocaleText", html)
            self.assertIn("collectSearchFields", html)
            self.assertIn("HAPI 中文", html)

            # Invalid locale tag rejected by both build_stats and validate_repository
            _write_json(i18n, {"invalid_tag_123!": {"name": "Bad"}})
            with self.assertRaises(MarketValidationError):
                build_stats(index, offline=True, repo_root=root)

            # Unknown field rejected
            _write_json(i18n, {"zh": {"name": "Ok", "extra": "Nope"}})
            with self.assertRaises(MarketValidationError):
                build_stats(index, offline=True, repo_root=root)

            # Oversized file rejected
            i18n.write_text(json.dumps({"zh": {"summary": "x" * 17000}}), encoding="utf-8")
            with self.assertRaises(MarketValidationError):
                build_stats(index, offline=True, repo_root=root)

            # Malformed i18n.json inside a real plugin entry fails validate_repository
            _write_json(
                root / "plugins" / pid / "meta.json",
                {
                    "id": pid,
                    "type": "code",
                    "name": "HAPI",
                    "summary": "Summary",
                    "author": "ByteJuno",
                    "repositoryUrl": "https://github.com/ByteJuno/theta-plugins",
                    "reportUrl": "https://github.com/ByteJuno/theta-plugins/issues",
                    "revoked": False,
                },
            )
            _write_json(
                root / "plugins" / pid / "versions" / "1.json",
                {
                    "version": "1.0.0",
                    "versionCode": 1,
                    "apiLevel": 2,
                    "sha256": "a" * 64,
                    "signerFingerprint": "b" * 64,
                    "mirrors": ["https://github.com/ByteJuno/theta-plugins/releases/download/v1/hapi.apk"],
                    "reviewSummary": "reviewed_source",
                    "repositoryUrl": "https://github.com/ByteJuno/theta-plugins",
                    "commit": "c" * 40,
                    "revoked": False,
                },
            )
            _write_json(i18n, {"zh": {}})
            with self.assertRaises(MarketValidationError):
                validate_repository(root)


if __name__ == "__main__":
    unittest.main()
