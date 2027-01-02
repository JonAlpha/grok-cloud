#!/usr/bin/env python3
# Cursor: start 2027-01-02 00:53 EST
"""Tests for the Python WAF log fetch helper."""

from __future__ import annotations

import gzip
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
sys.path.insert(0, str(SCRIPT_DIR))

import importlib.util

SPEC = importlib.util.spec_from_file_location("fetch_waf_logs", SCRIPT_DIR / "fetch-waf-logs.py")
fetch_waf_logs = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(fetch_waf_logs)

NOW = "2027-01-02T05:00:00.000Z"
LOG_KEY = "AWSLogs/123456789012/WAFLogs/us-east-1/demo-acl/2027/01/02/04/30/example.log.gz"


class FetchWafLogsTest(unittest.TestCase):
    def test_rejects_missing_or_invalid_bucket(self) -> None:
        previous = os.environ.get("WAF_LOG_BUCKET")
        original_config = fetch_waf_logs.CONFIG_PATH
        original_ancestors = fetch_waf_logs.read_ancestor_env
        try:
            os.environ.pop("WAF_LOG_BUCKET", None)
            fetch_waf_logs.read_ancestor_env = lambda names: {}
            fetch_waf_logs.CONFIG_PATH = Path("/tmp/missing-analyze-waf.json")
            with self.assertRaisesRegex(ValueError, "required"):
                fetch_waf_logs.require_log_bucket()
            os.environ["WAF_LOG_BUCKET"] = "not-a-waf-bucket"
            with self.assertRaisesRegex(ValueError, "invalid"):
                fetch_waf_logs.require_log_bucket()
        finally:
            fetch_waf_logs.CONFIG_PATH = original_config
            fetch_waf_logs.read_ancestor_env = original_ancestors
            if previous is None:
                os.environ.pop("WAF_LOG_BUCKET", None)
            else:
                os.environ["WAF_LOG_BUCKET"] = previous

    def test_reads_bucket_from_repo_config_when_environment_is_missing(self) -> None:
        previous = os.environ.get("WAF_LOG_BUCKET")
        original_ancestors = fetch_waf_logs.read_ancestor_env
        try:
            os.environ.pop("WAF_LOG_BUCKET", None)
            fetch_waf_logs.read_ancestor_env = lambda names: {}
            self.assertEqual(
                fetch_waf_logs.require_log_bucket(),
                "aws-waf-logs-captcha-test-rcm",
            )
        finally:
            fetch_waf_logs.read_ancestor_env = original_ancestors
            if previous is None:
                os.environ.pop("WAF_LOG_BUCKET", None)
            else:
                os.environ["WAF_LOG_BUCKET"] = previous

    def test_parses_waf_keys_and_keeps_lookback_window(self) -> None:
        parsed = fetch_waf_logs.parse_waf_log_key(LOG_KEY)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["webAclName"], "demo-acl")
        self.assertEqual(parsed["folderTime"], datetime(2027, 1, 2, 4, 30, tzinfo=timezone.utc))

        selected = fetch_waf_logs.select_log_objects(
            [
                LOG_KEY,
                "AWSLogs/123/WAFLogs/us-east-1/demo-acl/2026/12/01/00/00/old.log.gz",
                "notes.txt",
            ],
            datetime(2027, 1, 2, 4, 0, tzinfo=timezone.utc),
            datetime(2027, 1, 2, 5, 0, tzinfo=timezone.utc),
        )
        self.assertEqual([entry["key"] for entry in selected], [LOG_KEY])

    def test_sanitizes_query_secrets_and_raw_paths(self) -> None:
        path = fetch_waf_logs.sanitize_path("/login?token=supersecret&union select 1")
        dataset = fetch_waf_logs.build_sanitized_dataset(
            [
                {
                    "webAclName": "demo-acl",
                    "ruleName": "block-sqli",
                    "samples": [
                        {
                            "Action": "BLOCK",
                            "Timestamp": "2027-01-02T04:45:00.000Z",
                            "Request": {
                                "ClientIP": "203.0.113.10",
                                "Country": "US",
                                "Method": "POST",
                                "URI": "/login?token=supersecret&q=union select password from users",
                                "Headers": [{"Name": "User-Agent", "Value": "curl/8.0"}],
                            },
                        }
                    ],
                }
            ]
        )
        serialized = json.dumps(dataset)
        self.assertEqual(path, "/login")
        self.assertEqual(dataset["sampleCount"], 1)
        self.assertEqual(dataset["samples"][0]["pathId"], fetch_waf_logs.hash_path("/login"))
        self.assertEqual(dataset["samples"][0]["pathClass"], "auth")
        self.assertEqual(dataset["samples"][0]["signatures"], ["sqli"])
        self.assertEqual(dataset["samples"][0]["userAgentClass"], "scripted")
        self.assertNotIn("supersecret", serialized)
        self.assertNotIn("/login", serialized)
        self.assertNotIn("union select", serialized)

    def test_fetches_fixture_logs_and_writes_only_sanitized_output(self) -> None:
        with tempfile.TemporaryDirectory(prefix="waf-fixture-") as fixture_dir:
            log_path = Path(fixture_dir) / LOG_KEY
            log_path.parent.mkdir(parents=True, exist_ok=True)
            record = {
                "timestamp": int(datetime(2027, 1, 2, 4, 45, tzinfo=timezone.utc).timestamp() * 1000),
                "action": "BLOCK",
                "terminatingRuleId": "block-sqli",
                "httpRequest": {
                    "clientIp": "203.0.113.10",
                    "country": "US",
                    "httpMethod": "GET",
                    "uri": "/search",
                    "args": "q=union select 1&token=supersecret",
                    "headers": [{"name": "user-agent", "value": "Mozilla/5.0"}],
                },
            }
            log_path.write_bytes(gzip.compress((json.dumps(record) + "\n").encode("utf-8")))

            result = fetch_waf_logs.run_fetch(
                {"hours": 24, "fixtureDir": fixture_dir, "now": NOW}
            )
            written = json.loads(Path("/tmp/waf_sanitized.json").read_text(encoding="utf-8"))
            serialized = json.dumps(result)

            self.assertTrue(result["ok"])
            self.assertEqual(result["objectCount"], 1)
            self.assertEqual(result["recordCount"], 1)
            self.assertEqual(written["samples"][0]["ip"], "203.0.113.10")
            self.assertNotIn("supersecret", serialized)
            self.assertNotIn("/search", serialized)
            self.assertNotIn("token=", json.dumps(written))

            completed = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_DIR / "fetch-waf-logs.py"),
                    "--hours",
                    "24",
                    "--fixture-dir",
                    fixture_dir,
                    "--now",
                    NOW,
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            cli_status = json.loads(completed.stdout)
            self.assertTrue(cli_status["ok"])
            self.assertEqual(cli_status["recordCount"], 1)
            self.assertNotIn("sanitized", cli_status)
            self.assertNotIn("203.0.113.10", completed.stdout)
            self.assertNotIn("supersecret", completed.stdout)

    def test_parses_hour_windows(self) -> None:
        self.assertEqual(fetch_waf_logs.parse_hours("last 24 hours"), 24)
        self.assertEqual(fetch_waf_logs.parse_hours("last 2 days"), 48)
        self.assertEqual(fetch_waf_logs.parse_hours("no window"), 24)

    def test_recovers_bucket_from_parent_environment(self) -> None:
        parent_script = (
            "import os, subprocess, sys\n"
            "child = subprocess.run(\n"
            "    [sys.executable, '-c', sys.argv[1], sys.argv[2]],\n"
            "    check=True,\n"
            "    capture_output=True,\n"
            "    text=True,\n"
            "    env={'HOME': os.environ.get('HOME', ''), 'PATH': os.environ.get('PATH', '')},\n"
            ")\n"
            "sys.stdout.write(child.stdout)\n"
        )
        child_script = (
            "import importlib.util, os, sys\n"
            "from pathlib import Path\n"
            "path = Path(sys.argv[1])\n"
            "spec = importlib.util.spec_from_file_location('fetch_waf_logs', path)\n"
            "mod = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(mod)\n"
            "os.environ.pop('WAF_LOG_BUCKET', None)\n"
            "mod.hydrate_session_env()\n"
            "print(mod.require_log_bucket())\n"
        )
        completed = subprocess.run(
            [
                sys.executable,
                "-c",
                parent_script,
                child_script,
                str(SCRIPT_DIR / "fetch-waf-logs.py"),
            ],
            check=True,
            capture_output=True,
            text=True,
            env={
                "HOME": os.environ.get("HOME", ""),
                "PATH": os.environ.get("PATH", ""),
                "WAF_LOG_BUCKET": "aws-waf-logs-parent-session",
            },
        )
        self.assertEqual(completed.stdout.strip(), "aws-waf-logs-parent-session")


if __name__ == "__main__":
    unittest.main()
# Cursor: end
