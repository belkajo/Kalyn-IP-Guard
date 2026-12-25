"""Offline HTTP failure handling for the reputation checker."""

import importlib.util
import ipaddress
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError, URLError


HAS_DEPS = importlib.util.find_spec("sqlalchemy") is not None


def http_error(status):
    return HTTPError("https://example.invalid/check", status, "test error", {}, None)


def response(address, score):
    result = MagicMock()
    result.__enter__.return_value = result
    result.headers = {"X-RateLimit-Remaining": "10"}
    result.read.return_value = json.dumps({"data": {"ipAddress": address, "abuseConfidenceScore": score}}).encode()
    return result


@unittest.skipUnless(HAS_DEPS, "SQLAlchemy is required")
class ReputationFailureTests(unittest.TestCase):
    def setUp(self):
        from threat_guard import check_reputation

        self.module = check_reputation
        self.engine = MagicMock()
        self.addresses = [(1, ipaddress.ip_address("192.0.2.1").packed),
                          (2, ipaddress.ip_address("192.0.2.2").packed)]
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.pause = Path(self.directory.name) / "retry_at"

    def test_422_skips_only_the_invalid_ip(self):
        opener = MagicMock()
        opener.open.side_effect = [http_error(422), response("192.0.2.2", 91)]
        with patch.object(self.module, "build_opener", return_value=opener), \
             patch.object(self.module, "due_reputation_ips", return_value=self.addresses), \
             patch.object(self.module, "save_reputation") as save:
            result = self.module.run_checks(self.engine, "test-key", self.pause)
        self.assertEqual(result, (1, 1, 1, False))
        self.assertEqual(opener.open.call_count, 2)
        save.assert_called_once()
        _, ip_id, address, score, checked_at = save.call_args.args
        self.assertEqual((ip_id, str(address), score), (2, "192.0.2.2", 91))
        self.assertIsNotNone(checked_at)
        self.assertFalse(self.pause.exists())

    def test_authentication_and_service_failures_stop_processing(self):
        for error in (http_error(401), http_error(403), http_error(500), URLError("unavailable")):
            with self.subTest(error=type(error).__name__, status=getattr(error, "code", None)):
                opener = MagicMock()
                opener.open.side_effect = error
                with patch.object(self.module, "build_opener", return_value=opener), \
                     patch.object(self.module, "due_reputation_ips", return_value=self.addresses), \
                     patch.object(self.module, "save_reputation") as save:
                    with self.assertRaises(self.module.CheckError):
                        self.module.run_checks(self.engine, "test-key", self.pause)
                self.assertEqual(opener.open.call_count, 1)
                save.assert_not_called()


if __name__ == "__main__":
    unittest.main()
