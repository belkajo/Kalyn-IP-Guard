"""Offline CLI acceptance tests for the HAProxy collector."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
HEADER = "# table: public-https, type: ipv6, size:102400, used:{count}\n"


def record(address, expiry=4102444800, strikes=6):
    return (
        f"0x1234: key={address} use=0 exp=176029603 shard=0 "
        f"http_req_rate(5000)=0 gpt0={expiry} gpt1={strikes} "
        "gpt2=4102531200 gpt3=0 gpt4=0 "
        "gpc0_rate(300000)=0 gpc1_rate(300000)=0 gpc2_rate(300000)=0\n"
    )


class CollectorCliTests(unittest.TestCase):
    def run_capture(self, contents):
        with tempfile.TemporaryDirectory() as directory:
            capture = Path(directory) / "capture.txt"
            capture.write_text(contents, encoding="utf-8")
            return subprocess.run(
                [sys.executable, "-m", "threat_guard.collect", "--input-file", str(capture), "--dry-run"],
                cwd=ROOT, capture_output=True, text=True, timeout=10,
            )

    def assert_addresses(self, contents, expected):
        result = self.run_capture(contents)
        self.assertEqual(result.returncode, 0, result.stderr)
        actual = json.loads(result.stdout)
        self.assertCountEqual(actual, expected)

    def test_normalizes_and_deduplicates(self):
        capture = HEADER.format(count=3) + record("::ffff:198.51.100.105")
        capture += record("198.51.100.105") + record("2001:db8::1")
        self.assert_addresses(capture, ["198.51.100.105", "2001:db8::1"])

    def test_valid_empty_table(self):
        self.assert_addresses(HEADER.format(count=0), [])

    def test_ignores_expired_and_low_strike_bans(self):
        capture = HEADER.format(count=3) + record("192.0.2.1", expiry=1)
        capture += record("192.0.2.2", strikes=4) + record("192.0.2.3", strikes=5)
        self.assert_addresses(capture, ["192.0.2.3"])

    def test_malformed_response_is_a_failure(self):
        result = self.run_capture("not a HAProxy response\n")
        self.assertNotEqual(result.returncode, 0)

    def test_malformed_record_is_a_failure(self):
        result = self.run_capture(HEADER.format(count=1) + "0x1234: key=invalid gpt0=4102444800 gpt1=6\n")
        self.assertNotEqual(result.returncode, 0)


class SetupCliTests(unittest.TestCase):
    def test_help_does_not_require_database_access(self):
        result = subprocess.run(
            [sys.executable, "-m", "threat_guard.db_setup", "--help"],
            cwd=ROOT, capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("usage", result.stdout.lower())


if __name__ == "__main__":
    unittest.main()
