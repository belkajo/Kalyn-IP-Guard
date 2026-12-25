"""Collect qualifying HAProxy bans into blocked_ips."""

import argparse
from contextlib import contextmanager
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import threading
import time

from .config import ConfigurationError, required, settings
from .database import create_database_engine, upsert_blocked_ips


HEADER = re.compile(r'# table:\s*public-https,\s*type:\s*ipv6,\s*size:\s*\d+,\s*used:\s*(\d+)')
RECORD = re.compile(r'0x[0-9a-fA-F]+:\s+(.+)')


class CollectionError(Exception):
    """The source could not be collected or validated."""


def parse_response(output, now=None):
    now = int(time.time()) if now is None else now
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    header = HEADER.fullmatch(lines[0]) if lines else None
    if not header or len(lines) - 1 > int(header.group(1)):
        raise CollectionError('Invalid HAProxy table header or record count')
    addresses = set()
    for line in lines[1:]:
        record = RECORD.fullmatch(line)
        if not record:
            raise CollectionError('Invalid HAProxy table record')
        fields = record.group(1).split()

        def field(name):
            matches = [item[len(name) + 1:] for item in fields if item.startswith(name + '=')]
            if len(matches) != 1:
                raise CollectionError('Missing or duplicate HAProxy record field')
            return matches[0]

        try:
            raw_ip = field('key')
            if '%' in raw_ip:
                raise ValueError
            address = ipaddress.ip_address(raw_ip)
            if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
                address = address.ipv4_mapped
            expiry, strikes = field('gpt0'), field('gpt1')
            if not expiry.isdecimal() or not strikes.isdecimal():
                raise ValueError
            expiry, strikes = int(expiry), int(strikes)
        except ValueError:
            raise CollectionError('Invalid HAProxy IP, expiry or strike count') from None
        if expiry > now and strikes >= 5:
            addresses.add(address)
    return sorted(addresses, key=lambda address: (address.version, int(address)))


def fetch_response(values):
    host = required(values, 'SSH_HOST')
    user = required(values, 'SSH_USER')
    remote_command = required(values, 'SSH_REMOTE_COMMAND')
    if not re.fullmatch(r'[A-Za-z0-9_.:%-]+', host) or host.startswith('-'):
        raise ConfigurationError('Invalid SSH_HOST')
    if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.-]*', user):
        raise ConfigurationError('Invalid SSH_USER')
    if not remote_command.strip() or any(ord(character) < 32 or ord(character) == 127 for character in remote_command):
        raise ConfigurationError('Invalid SSH_REMOTE_COMMAND')
    key = Path(required(values, 'SSH_KEY_PATH')).expanduser().resolve()
    if not key.is_file():
        raise ConfigurationError('SSH_KEY_PATH must point to an SSH key file')
    command = ['ssh', '-i', str(key), '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes',
               '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=10',
               f'{user}@{host}', remote_command]
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise CollectionError('SSH command could not complete') from None
    if result.returncode != 0:
        raise CollectionError('SSH command failed')
    return result.stdout


@contextmanager
def collection_lock(directory=None, marker_name='collect.lock'):
    directory = directory or Path.home() / '.local/state/kalyn-threat-guard'
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    marker = directory / marker_name
    # Lock the stable directory inode, so removing the marker cannot let a
    # second process lock a different inode while this process is still running.
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    previous_mask = None
    previous_handler = None
    marker_opened = False
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise CollectionError('Another collection is running') from None
        if threading.current_thread() is threading.main_thread():
            previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM})
            previous_handler = signal.signal(signal.SIGTERM, _terminate_collection)
        try:
            marker_fd = os.open(marker, os.O_CREAT | os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            marker_opened = True
            os.close(marker_fd)
            if previous_mask is not None:
                signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
            yield
        finally:
            if previous_mask is not None:
                signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM})
            try:
                if marker_opened:
                    marker.unlink(missing_ok=True)
            finally:
                if previous_handler is not None:
                    signal.signal(signal.SIGTERM, previous_handler)
    finally:
        os.close(descriptor)
        if previous_mask is not None:
            signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)


def _terminate_collection(signum, frame):
    raise SystemExit(128 + signum)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input-file', type=Path, help='Read a captured response for offline testing')
    parser.add_argument('--dry-run', action='store_true', help='Print normalized IPs without writing to MySQL')
    args = parser.parse_args()
    if args.input_file and not args.dry_run:
        parser.error('--input-file requires --dry-run')
    try:
        if args.input_file:
            addresses = parse_response(args.input_file.read_text(encoding='utf-8'))
            print(json.dumps([str(address) for address in addresses]))
            return 0
        values = settings()
        with collection_lock():
            addresses = parse_response(fetch_response(values))
            if args.dry_run:
                print(json.dumps([str(address) for address in addresses]))
                return 0
            if addresses:
                engine = create_database_engine(values)
                try:
                    with engine.begin() as connection:
                        upsert_blocked_ips(connection, addresses)
                finally:
                    engine.dispose()
            print(f'Collection succeeded: {len(addresses)} qualifying IPs.')
    except (ConfigurationError, CollectionError) as error:
        print(str(error), file=sys.stderr)
        return 1
    except Exception:
        print('Collection failed; check input, configuration and database availability.', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
