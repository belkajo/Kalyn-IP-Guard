"""Apply the Alembic migrations to the configured existing database."""

import argparse
from pathlib import Path
import sys

from alembic import command
from alembic.config import Config

from .config import ConfigurationError, settings
from .database import create_database_engine


def apply_migrations(engine):
    config = Config(str(Path(__file__).resolve().parents[1] / 'alembic.ini'))
    with engine.begin() as connection:
        config.attributes['connection'] = connection
        command.upgrade(config, 'head')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply', action='store_true', help='Apply pending migrations to the configured database')
    args = parser.parse_args()
    if not args.apply:
        parser.error('No changes made. Pass --apply to run migrations.')
    try:
        engine = create_database_engine(settings())
        try:
            apply_migrations(engine)
        finally:
            engine.dispose()
    except ConfigurationError as error:
        print(str(error), file=sys.stderr)
        return 1
    except Exception:
        print('Database setup failed; check connection, TLS and database permissions.', file=sys.stderr)
        return 1
    print('Database migrations are up to date.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
