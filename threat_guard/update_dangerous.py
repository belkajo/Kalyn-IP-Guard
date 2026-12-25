"""Promote confirmed high-score blocked IPs to the independent dangerous list."""

import argparse
from datetime import datetime, timezone
from pathlib import Path
import sys

from sqlalchemy import delete, insert, or_, select, update

from .collect import CollectionError, collection_lock
from .config import ConfigurationError, settings
from .database import create_database_engine
from .models import BlockedIp, DangerousIp


def lock_candidates(connection):
    blocked = BlockedIp.__table__
    dangerous = DangerousIp.__table__
    already_listed = select(dangerous.c.id).where(dangerous.c.blocked_ip_id == blocked.c.id).exists()
    # Lock parent rows in a consistent order before modifying the child list.
    return connection.execute(
        select(blocked.c.id, blocked.c.last_seen_at, blocked.c.abuseipdb_score)
        .where(or_(blocked.c.abuseipdb_score > 80, already_listed))
        .order_by(blocked.c.id).with_for_update()
    ).all()


def promote_dangerous(connection, now):
    """Promote within the caller's transaction. Timestamps must be naive UTC."""
    if now.tzinfo is not None:
        raise ValueError('now must be a naive UTC datetime')
    dangerous = DangerousIp.__table__
    candidates = lock_candidates(connection)
    inserted = refreshed = 0
    for start in range(0, len(candidates), 500):
        batch = candidates[start:start + 500]
        ids = [row.id for row in batch]
        existing = dict(connection.execute(
            select(dangerous.c.blocked_ip_id, dangerous.c.added_at)
            .where(dangerous.c.blocked_ip_id.in_(ids)).with_for_update()
        ).all())
        new_rows = []
        for ip_id, last_seen_at, score in batch:
            if ip_id not in existing:
                if score is not None and score > 80:
                    new_rows.append({'blocked_ip_id': ip_id, 'added_at': now})
                    inserted += 1
            elif last_seen_at > existing[ip_id]:
                connection.execute(update(dangerous).where(
                    dangerous.c.blocked_ip_id == ip_id,
                    dangerous.c.added_at < last_seen_at
                ).values(added_at=last_seen_at))
                refreshed += 1
        if new_rows:
            connection.execute(insert(dangerous), new_rows)
    return inserted, refreshed


def update_dangerous(connection, now):
    """Remove unconfirmed entries and promote in the caller's transaction."""
    if now.tzinfo is not None:
        raise ValueError('now must be a naive UTC datetime')
    dangerous = DangerousIp.__table__
    candidates = lock_candidates(connection)
    low_score_ids = [row.id for row in candidates
                     if row.abuseipdb_score is None or row.abuseipdb_score < 80]
    removed = 0
    for start in range(0, len(low_score_ids), 500):
        result = connection.execute(delete(dangerous).where(
            dangerous.c.blocked_ip_id.in_(low_score_ids[start:start + 500])))
        removed += result.rowcount
    inserted, refreshed = promote_dangerous(connection, now)
    return removed, inserted, refreshed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    try:
        directory = Path.home() / '.local/state/kalyn-threat-guard/dangerous'
        with collection_lock(directory, 'dangerous.lock'):
            engine = create_database_engine(settings())
            try:
                with engine.begin() as connection:
                    removed, inserted, refreshed = update_dangerous(
                        connection, datetime.now(timezone.utc).replace(tzinfo=None))
            finally:
                engine.dispose()
        print(f'Dangerous IPs removed: {removed}, added: {inserted}, refreshed: {refreshed}.')
    except (ConfigurationError, CollectionError) as error:
        print(str(error), file=sys.stderr)
        return 1
    except Exception:
        print('Dangerous IP update failed; check configuration and database availability.', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
