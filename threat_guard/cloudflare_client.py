"""Cloudflare Lists API client. Requests never follow redirects."""

import json
import re
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .config import ConfigurationError, required


class CloudflareError(RuntimeError):
    """A Cloudflare operation could not be completed safely."""


class CloudflareRejected(CloudflareError):
    """Cloudflare explicitly rejected a request before accepting it."""


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def valid_id(value):
    return isinstance(value, str) and re.fullmatch(r'[0-9a-fA-F]{32}', value) is not None


class CloudflareClient:
    def __init__(self, values):
        account = required(values, 'CLOUDFLARE_ACCOUNT_ID')
        list_id = required(values, 'CLOUDFLARE_LIST_ID')
        if not valid_id(account) or not valid_id(list_id):
            raise ConfigurationError('Invalid Cloudflare account or list ID')
        token = values.get('CLOUDFLARE_API_TOKEN') or required(values, 'CLOUDFLARE_API_KEY')
        if any(character.isspace() for character in token):
            raise ConfigurationError('Invalid Cloudflare credential')
        email = values.get('CLOUDFLARE_API_EMAIL')
        if email and not values.get('CLOUDFLARE_API_TOKEN'):
            if any(character.isspace() for character in email):
                raise ConfigurationError('Invalid Cloudflare API email')
            self._headers = {'X-Auth-Key': token, 'X-Auth-Email': email}
        else:
            self._headers = {'Authorization': f'Bearer {token}'}
        self._base = f'https://api.cloudflare.com/client/v4/accounts/{account}/rules/lists'
        self._list = f'{self._base}/{list_id}'
        self._opener = build_opener(NoRedirect())

    def _request(self, method, url, body=None):
        headers = {**self._headers, 'Accept': 'application/json'}
        data = None
        if body is not None:
            data = json.dumps(body).encode('utf-8')
            headers['Content-Type'] = 'application/json'
        request = Request(url, data=data, headers=headers, method=method)
        try:
            with self._opener.open(request, timeout=20) as response:
                raw = response.read(8_388_609)
        except HTTPError as error:
            if 400 <= error.code < 500 and error.code != 408:
                raise CloudflareRejected(f'Cloudflare returned HTTP {error.code}') from None
            raise CloudflareError(f'Cloudflare returned HTTP {error.code}') from None
        except (URLError, OSError, TimeoutError, ValueError):
            raise CloudflareError('Cloudflare request failed') from None
        if len(raw) > 8_388_608:
            raise CloudflareError('Cloudflare response too large')
        try:
            response = json.loads(raw)
            if not isinstance(response, dict) or response.get('success') is not True:
                raise ValueError
        except (ValueError, TypeError):
            raise CloudflareError('Invalid Cloudflare response') from None
        return response

    def list_items(self):
        items = []
        cursor = None
        seen = set()
        while True:
            query = {'per_page': 500}
            if cursor:
                query['cursor'] = cursor
            response = self._request('GET', f'{self._list}/items?{urlencode(query)}')
            page = response.get('result')
            if not isinstance(page, list) or any(
                not isinstance(item, dict) or not isinstance(item.get('ip'), str)
                or not valid_id(item.get('id')) for item in page
            ):
                raise CloudflareError('Invalid Cloudflare list items')
            items.extend(page)
            info = response.get('result_info') or {}
            cursors = info.get('cursors') or {} if isinstance(info, dict) else None
            if not isinstance(cursors, dict):
                raise CloudflareError('Invalid Cloudflare pagination')
            cursor = cursors.get('after')
            if not cursor:
                return items
            if not isinstance(cursor, str) or cursor in seen:
                raise CloudflareError('Invalid Cloudflare pagination cursor')
            seen.add(cursor)

    def _submit(self, method, body):
        response = self._request(method, f'{self._list}/items', body)
        result = response.get('result')
        operation_id = result.get('operation_id') if isinstance(result, dict) else None
        if not valid_id(operation_id):
            raise CloudflareError('Cloudflare did not return an operation ID')
        return operation_id

    def add_items(self, ips):
        return self._submit('POST', [{'ip': ip} for ip in ips])

    def delete_items(self, ids):
        ids = list(ids)
        if not ids or any(not valid_id(item_id) for item_id in ids):
            raise CloudflareError('Invalid Cloudflare deletion IDs')
        return self._submit('DELETE', {'items': [{'id': item_id} for item_id in ids]})

    def operation_status(self, operation_id):
        if not valid_id(operation_id):
            raise CloudflareError('Invalid Cloudflare operation ID')
        response = self._request('GET', f'{self._base}/bulk_operations/{operation_id}')
        result = response.get('result')
        status = result.get('status') if isinstance(result, dict) else None
        if status not in ('pending', 'running', 'completed', 'failed'):
            raise CloudflareError('Invalid Cloudflare operation status')
        return status
