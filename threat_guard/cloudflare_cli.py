"""Shared command-line setup for Cloudflare synchronization."""

import argparse
from pathlib import Path
import sys

from .cloudflare_client import CloudflareClient, CloudflareError
from .cloudflare_sync import reconcile_cloudflare, sync_cloudflare
from .collect import CollectionError
from .config import ConfigurationError, settings
from .database import create_database_engine


def run(mode):
    parser = argparse.ArgumentParser(description=f'{mode.capitalize()} the managed Cloudflare IP list.')
    parser.parse_args()
    try:
        values = settings()
        client = CloudflareClient(values)
        directory = (Path.home() / '.local/state/kalyn-threat-guard/cloudflare'
                     / f"{values['CLOUDFLARE_ACCOUNT_ID']}-{values['CLOUDFLARE_LIST_ID']}")
        engine = create_database_engine(values)
        try:
            operation = reconcile_cloudflare if mode == 'reconcile' else sync_cloudflare
            result = operation(engine, client, directory)
        finally:
            engine.dispose()
        print(f'Cloudflare {mode}: ' + ', '.join(f'{key}={value}' for key, value in result.items()))
        if result.get('unknown_items', 0):
            print('Cloudflare contains IPs missing from blocked_ips; resolve before syncing.',
                  file=sys.stderr)
            return 1
    except (ConfigurationError, CollectionError, CloudflareError) as error:
        print(str(error), file=sys.stderr)
        return 1
    except Exception:
        print('Cloudflare processing failed; check configuration, database and service availability.',
              file=sys.stderr)
        return 1
    return 0
