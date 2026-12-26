"""Offline checks for Cloudflare operation recovery."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from threat_guard.cloudflare_client import CloudflareError, CloudflareRejected
from threat_guard.cloudflare_sync import resume_operation, submit_operation


class CloudflareStateTests(unittest.TestCase):
    def test_lost_submission_response_blocks_further_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'pending.json'
            client = Mock()
            client.add_items.side_effect = OSError('response lost')
            with self.assertRaises(OSError):
                submit_operation(None, client, path, 'add', ['192.0.2.1'])
            self.assertIsNone(json.loads(path.read_text())['operation_id'])
            with self.assertRaises(CloudflareError):
                resume_operation(None, client, path)
            client.list_items.assert_not_called()
            client.add_items.assert_called_once()
            self.assertTrue(path.exists())

    def test_explicit_rejection_removes_pending_intent(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'pending.json'
            client = Mock()
            client.delete_items.side_effect = CloudflareRejected('HTTP 429')
            with self.assertRaises(CloudflareRejected):
                submit_operation(None, client, path, 'delete', ['a' * 32])
            self.assertFalse(path.exists())


if __name__ == '__main__':
    unittest.main()
