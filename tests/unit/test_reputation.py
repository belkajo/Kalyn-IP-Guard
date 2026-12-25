import ipaddress
import json
from datetime import datetime, timedelta
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, Mock, patch
from urllib.error import HTTPError, URLError

from sqlalchemy.dialects import mysql

from threat_guard.check_reputation import (
    CheckError, InvalidResponse, QuotaExceeded, check_address, is_confirmed, is_due,
    read_pause, retry_time, run_checks, write_pause,
)
from threat_guard.database import due_reputation_ips, save_reputation


class ReputationTests(unittest.TestCase):
    def test_policy(self):
        now = datetime(2030, 1, 8)
        self.assertTrue(is_due(None, now))
        self.assertFalse(is_due(now - timedelta(days=7) + timedelta(microseconds=1), now))
        self.assertTrue(is_due(now - timedelta(days=7), now))
        self.assertFalse(is_confirmed(79))
        self.assertTrue(is_confirmed(80))
        self.assertFalse(is_confirmed(True))

    @patch('threat_guard.check_reputation.build_opener')
    def test_valid_response_and_key_header(self, opener):
        response = opener.return_value.open.return_value.__enter__.return_value
        response.read.return_value = json.dumps({'data': {
            'ipAddress': '::ffff:192.0.2.1', 'abuseConfidenceScore': 80}}).encode()
        response.headers = {'X-RateLimit-Remaining': '10'}
        score, _ = check_address(ipaddress.ip_address('192.0.2.1'), 'test-key')
        self.assertEqual(score, 80)
        request = opener.return_value.open.call_args.args[0]
        self.assertEqual(request.get_header('Key'), 'test-key')
        self.assertNotIn('test-key', request.full_url)
        self.assertEqual(opener.return_value.open.call_args.kwargs['timeout'], 15)

    @patch('threat_guard.check_reputation.build_opener')
    def test_invalid_ip_or_score_rejected(self, opener):
        response = opener.return_value.open.return_value.__enter__.return_value
        response.headers = {}
        for ip, score in [('192.0.2.2', 90), ('192.0.2.1', -1),
                          ('192.0.2.1', 101), ('192.0.2.1', True)]:
            response.read.return_value = json.dumps({'data': {
                'ipAddress': ip, 'abuseConfidenceScore': score}}).encode()
            with self.subTest(ip=ip, score=score), self.assertRaises(CheckError):
                check_address(ipaddress.ip_address('192.0.2.1'), 'test-key')

    @patch('threat_guard.check_reputation.build_opener')
    def test_quota_auth_and_network_errors(self, opener):
        for error, expected in [
            (HTTPError('https://example.invalid', 429, 'limited',
                       {'Retry-After': '60'}, None), QuotaExceeded),
            (HTTPError('https://example.invalid', 401, 'bad', {}, None), CheckError),
            (URLError('failure'), CheckError),
        ]:
            opener.return_value.open.side_effect = error
            with self.subTest(error=type(error).__name__), self.assertRaises(expected):
                check_address(ipaddress.ip_address('192.0.2.1'), 'test-key')

    def test_pause_persists_and_expires(self):
        self.assertEqual(retry_time({'Retry-After': '60'}, 1000), 1060)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'retry_at'
            write_pause(path, 1060)
            self.assertTrue(read_pause(path, 1000))
            self.assertFalse(read_pause(path, 1060))

    def test_selection_and_update_sql(self):
        connection = Mock()
        connection.execute.return_value.all.return_value = []
        due_reputation_ips(connection, datetime(2030, 1, 1))
        sql = str(connection.execute.call_args.args[0].compile(dialect=mysql.dialect()))
        self.assertIn('abuseipdb_checked_at IS NULL', sql)
        self.assertIn('abuseipdb_checked_at <=', sql)
        connection.execute.return_value.rowcount = 1
        save_reputation(connection, 7, ipaddress.ip_address('192.0.2.1'), 80, datetime(2030, 1, 1))
        sql = str(connection.execute.call_args.args[0].compile(dialect=mysql.dialect()))
        self.assertIn('abuseipdb_score', sql)
        self.assertIn('abuseipdb_checked_at', sql)
        self.assertNotIn('public_blacklist', sql)

    @patch('threat_guard.check_reputation.check_address')
    @patch('threat_guard.check_reputation.due_reputation_ips')
    @patch('threat_guard.check_reputation.save_reputation')
    def test_quota_does_not_mark_failed_check(self, save, due, check):
        engine = MagicMock()
        due.return_value = [(1, b'\xc0\x00\x02\x01'), (2, b'\xc0\x00\x02\x02')]
        check.side_effect = [(80, {'X-RateLimit-Remaining': '1'}), QuotaExceeded(9999999999)]
        with tempfile.TemporaryDirectory() as directory:
            pause = Path(directory) / 'retry_at'
            self.assertEqual(run_checks(engine, 'test-key', pause), (1, 1, 0, True))
            self.assertTrue(pause.exists())
        self.assertEqual(save.call_count, 1)

    @patch('threat_guard.check_reputation.check_address')
    @patch('threat_guard.check_reputation.due_reputation_ips')
    @patch('threat_guard.check_reputation.save_reputation')
    def test_invalid_response_does_not_starve_later_addresses(self, save, due, check):
        engine = MagicMock()
        due.return_value = [(1, b'\xc0\x00\x02\x01'), (2, b'\xc0\x00\x02\x02')]
        check.side_effect = [InvalidResponse('invalid'), (80, {'X-RateLimit-Remaining': '10'})]
        with tempfile.TemporaryDirectory() as directory:
            result = run_checks(engine, 'test-key', Path(directory) / 'retry_at')
        self.assertEqual(result, (1, 1, 1, False))
        save.assert_called_once()
        self.assertEqual(save.call_args.args[1], 2)

    @patch('threat_guard.check_reputation.check_address')
    @patch('threat_guard.check_reputation.due_reputation_ips')
    @patch('threat_guard.check_reputation.save_reputation')
    def test_invalid_response_still_respects_quota(self, save, due, check):
        engine = MagicMock()
        due.return_value = [(1, b'\xc0\x00\x02\x01'), (2, b'\xc0\x00\x02\x02')]
        check.side_effect = InvalidResponse('invalid', {'X-RateLimit-Remaining': '0'})
        with tempfile.TemporaryDirectory() as directory:
            pause = Path(directory) / 'retry_at'
            self.assertEqual(run_checks(engine, 'test-key', pause), (0, 0, 1, True))
            self.assertTrue(pause.exists())
        save.assert_not_called()
        check.assert_called_once()


if __name__ == '__main__':
    unittest.main()
