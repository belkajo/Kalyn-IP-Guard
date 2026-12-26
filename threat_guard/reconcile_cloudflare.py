"""Reconcile locally recorded Cloudflare list membership."""

import sys

from .cloudflare_cli import run

if __name__ == '__main__':
    sys.exit(run('reconcile'))
