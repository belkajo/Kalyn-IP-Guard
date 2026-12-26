"""Offline checks for Cloudflare request construction and pagination."""

import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from threat_guard.cloudflare_client import CloudflareClient, CloudflareError, CloudflareRejected


class CloudflareClientTests(unittest.TestCase):
    def setUp(self):
        self.client = CloudflareClient({
            'CLOUDFLARE_ACCOUNT_ID': 'a' * 32,
            'CLOUDFLARE_LIST_ID': 'b' * 32,
            'CLOUDFLARE_API_TOKEN': 'test-secret',
        })

    def test_follows_cursors_until_complete(self):
        pages = [
            {'result': [{'ip': '192.0.2.1', 'id': 'c' * 32}],
             'result_info': {'cursors': {'after': 'next'}}},
            {'result': [{'ip': '2001:db8::1', 'id': 'd' * 32}]},
        ]
        with patch.object(self.client, '_request', side_effect=pages) as request:
            self.assertEqual(len(self.client.list_items()), 2)
        self.assertIn('per_page=500', request.call_args_list[0].args[1])
        self.assertIn('cursor=next', request.call_args_list[1].args[1])

    def test_repeated_cursor_fails(self):
        page = {'result': [], 'result_info': {'cursors': {'after': 'same'}}}
        with patch.object(self.client, '_request', return_value=page):
            with self.assertRaises(CloudflareError):
                self.client.list_items()

    def test_invalid_page_fails_without_returning_partial_results(self):
        with patch.object(self.client, '_request', return_value={'result': [{'ip': '192.0.2.1'}]}):
            with self.assertRaises(CloudflareError):
                self.client.list_items()

    def test_write_payloads(self):
        with patch.object(self.client, '_request',
                          return_value={'result': {'operation_id': 'e' * 32}}) as request:
            self.assertEqual(self.client.add_items(['192.0.2.1']), 'e' * 32)
            self.assertEqual(request.call_args.args[2], [{'ip': '192.0.2.1'}])
            self.client.delete_items(['c' * 32])
            self.assertEqual(request.call_args.args[0], 'DELETE')
            self.assertEqual(request.call_args.args[2], {'items': [{'id': 'c' * 32}]})
            with self.assertRaises(CloudflareError):
                self.client.delete_items([])

    def test_http_errors_do_not_include_credentials_or_response_body(self):
        error = HTTPError('https://api.cloudflare.com', 429, 'test-secret', {}, None)
        with patch.object(self.client._opener, 'open', side_effect=error):
            with self.assertRaises(CloudflareRejected) as raised:
                self.client.list_items()
        self.assertNotIn('test-secret', str(raised.exception))


if __name__ == '__main__':
    unittest.main()
