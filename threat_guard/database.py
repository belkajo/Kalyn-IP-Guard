"""Synchronous SQLAlchemy engine and transactional MySQL writes."""

from datetime import datetime, timezone

from sqlalchemy import URL, create_engine, func
from sqlalchemy.dialects.mysql import insert

from .config import mysql_options
from .models import BlockedIp


def create_database_engine(values):
    options = mysql_options(values)
    url = URL.create('mysql+pymysql', username=options.pop('username'),
                     password=options.pop('password'), host=options.pop('host'),
                     port=options.pop('port'), database=options.pop('database'))
    return create_engine(url, connect_args={**options, 'connect_timeout': 10},
                         pool_pre_ping=True, hide_parameters=True)


def upsert_blocked_ips(connection, addresses, observed_at=None):
    observed_at = observed_at or datetime.now(timezone.utc).replace(tzinfo=None)
    addresses = list(addresses)
    for start in range(0, len(addresses), 500):
        rows = [{'ip': address.packed, 'first_seen_at': observed_at,
                 'last_seen_at': observed_at} for address in addresses[start:start + 500]]
        statement = insert(BlockedIp).values(rows)
        statement = statement.on_duplicate_key_update(
            last_seen_at=func.greatest(BlockedIp.last_seen_at, observed_at))
        connection.execute(statement)
