"""Synchronize the newest dangerous IPs to Cloudflare."""

import sys

from .cloudflare_cli import run

if __name__ == '__main__':
    sys.exit(run('sync'))
