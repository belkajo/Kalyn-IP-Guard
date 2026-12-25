"""Check due blocked IPs against AbuseIPDB without submitting reports."""

import argparse
from datetime import datetime, timedelta, timezone
import ipaddress
import json
import os
from pathlib import Path
import sys
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .collect import CollectionError, collection_lock
from .config import ConfigurationError, required, settings
from .database import create_database_engine, due_reputation_ips, save_reputation


class CheckError(Exception):
    """A reputation check could not be completed safely."""


class InvalidResponse(CheckError):
    """The response for one address could not be validated."""

    def __init__(self, message, headers=None):
        super().__init__(message)
        self.headers = headers or {}


class QuotaExceeded(CheckError):
    def __init__(self, retry_at):
        super().__init__('AbuseIPDB rate limit reached')
        self.retry_at = retry_at


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def is_confirmed(score):
    return type(score) is int and 80 <= score <= 100


def is_due(checked_at, now):
    return checked_at is None or checked_at <= now - timedelta(days=7)


def canonical_address(value):
    address = ipaddress.ip_address(value)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


def retry_time(headers, now):
    headers = headers or {}
    candidates = []
    for name, offset in (('X-RateLimit-Reset', 0), ('Retry-After', now)):
        try:
            value = int(headers.get(name, ''))
            if value > 0 and value + offset > now:
                candidates.append(value + offset)
        except (TypeError, ValueError):
            pass
    if candidates:
        return max(candidates)
    tomorrow = datetime.fromtimestamp(now, timezone.utc).date() + timedelta(days=1)
    return int(datetime.combine(tomorrow, datetime.min.time(), timezone.utc).timestamp())


def check_address(address, api_key):
    if not api_key or any(character.isspace() for character in api_key):
        raise ConfigurationError('Invalid ABUSEIPDB_API_KEY')
    url = 'https://api.abuseipdb.com/api/v2/check?' + urlencode({'ipAddress': str(address)})
    request = Request(url, headers={'Key': api_key, 'Accept': 'application/json'}, method='GET')
    opener = build_opener(NoRedirect())
    try:
        with opener.open(request, timeout=15) as response:
            headers = response.headers
            body = response.read(1_048_577)
    except HTTPError as error:
        if error.code == 429:
            raise QuotaExceeded(retry_time(error.headers, time.time())) from None
        if error.code in (401, 403):
            raise CheckError('AbuseIPDB authentication or permission failed') from None
        if error.code == 422:
            raise InvalidResponse('AbuseIPDB rejected this address', error.headers) from None
        raise CheckError(f'AbuseIPDB returned HTTP {error.code}') from None
    except (URLError, TimeoutError, OSError):
        raise CheckError('AbuseIPDB request failed') from None
    if len(body) > 1_048_576:
        raise InvalidResponse('AbuseIPDB response too large', headers)
    try:
        data = json.loads(body)['data']
        if not isinstance(data['ipAddress'], str):
            raise ValueError
        response_address = canonical_address(data['ipAddress'])
        score = data['abuseConfidenceScore']
        if response_address != address or type(score) is not int or not 0 <= score <= 100:
            raise ValueError
    except (ValueError, TypeError, KeyError):
        raise InvalidResponse('Invalid AbuseIPDB response', headers) from None
    return score, headers


def read_pause(path, now):
    if not path.exists():
        return False
    try:
        retry_at = int(path.read_text(encoding='ascii'))
    except (ValueError, OSError):
        raise CheckError('Invalid local AbuseIPDB rate-limit state') from None
    return retry_at > now


def write_pause(path, retry_at):
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='ascii', dir=path.parent, delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(str(int(retry_at)))
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def rate_exhausted(headers):
    try:
        return int(headers.get('X-RateLimit-Remaining', '')) <= 0
    except (ValueError, TypeError):
        return False


def run_checks(engine, api_key, pause_file):
    if read_pause(pause_file, time.time()):
        return 0, 0, 0, True
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    with engine.connect() as connection:
        rows = due_reputation_ips(connection, now - timedelta(days=7))
    checked = confirmed = failed = 0
    for ip_id, packed_ip in rows:
        address = canonical_address(bytes(packed_ip))
        try:
            score, headers = check_address(address, api_key)
        except QuotaExceeded as error:
            write_pause(pause_file, error.retry_at)
            return checked, confirmed, failed, True
        except InvalidResponse as error:
            failed += 1
            if rate_exhausted(error.headers):
                write_pause(pause_file, retry_time(error.headers, time.time()))
                return checked, confirmed, failed, True
            continue
        exhausted = rate_exhausted(headers)
        if exhausted:
            write_pause(pause_file, retry_time(headers, time.time()))
        checked_at = datetime.now(timezone.utc).replace(tzinfo=None)
        with engine.begin() as connection:
            save_reputation(connection, ip_id, address, score, checked_at)
        checked += 1
        confirmed += int(is_confirmed(score))
        if exhausted:
            return checked, confirmed, failed, True
    return checked, confirmed, failed, False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    try:
        values = settings()
        api_key = required(values, 'ABUSEIPDB_API_KEY')
        if any(character.isspace() for character in api_key):
            raise ConfigurationError('Invalid ABUSEIPDB_API_KEY')
        directory = Path.home() / '.local/state/kalyn-threat-guard/reputation'
        with collection_lock(directory, 'reputation.lock'):
            engine = create_database_engine(values)
            try:
                checked, confirmed, failed, paused = run_checks(engine, api_key, directory / 'retry_at')
            finally:
                engine.dispose()
        print(f'AbuseIPDB checks: {checked}, confirmed: {confirmed}, invalid responses: {failed}.')
        if paused:
            print('Rate limit reached; checks paused until the recorded reset time.')
    except (ConfigurationError, CollectionError, CheckError) as error:
        print(str(error), file=sys.stderr)
        return 1
    except Exception:
        print('Reputation check failed; check configuration and service availability.', file=sys.stderr)
        return 1
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
