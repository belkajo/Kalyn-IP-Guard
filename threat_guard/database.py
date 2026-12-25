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


def due_reputation_ips(connection, checked_before):
    from sqlalchemy import or_, select

    statement = select(BlockedIp.id, BlockedIp.ip).where(
        or_(BlockedIp.abuseipdb_checked_at.is_(None),
            BlockedIp.abuseipdb_checked_at <= checked_before)
    ).order_by(BlockedIp.abuseipdb_checked_at, BlockedIp.id)
    return connection.execute(statement).all()


def save_reputation(connection, ip_id, address, score, checked_at):
    from sqlalchemy import update

    statement = update(BlockedIp).where(BlockedIp.id == ip_id, BlockedIp.ip == address.packed).values(
        abuseipdb_score=score, abuseipdb_checked_at=checked_at)
    result = connection.execute(statement)
    if result.rowcount != 1:
        raise RuntimeError('Blocked IP no longer exists')
