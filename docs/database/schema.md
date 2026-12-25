# MySQL schema

The initial Alembic revision creates two tables in the configured existing MySQL 8.4 database. The SQLAlchemy models live in `threat_guard/models.py`. The setup command has not been run against a live database.

## `blocked_ips`

| Column | Type | Meaning |
| --- | --- | --- |
| `id` | `BIGINT UNSIGNED` primary key | Internal identifier |
| `ip` | `VARBINARY(16)` unique, not null | Canonical IP address |
| `first_seen_at` | `DATETIME(6)` not null | First qualifying observation |
| `last_seen_at` | `DATETIME(6)` not null | Most recent qualifying observation |
| `public_blacklist_listed` | `BOOLEAN` nullable | Last successful public blacklist result, or NULL if unchecked |
| `public_blacklist_checked_at` | `DATETIME(6)` nullable | Time of last successful check |

IPv4 is stored as four bytes and IPv6 as sixteen. IPv4-mapped IPv6 is normalized to IPv4 before writing. Timestamps are UTC. The collector updates only `last_seen_at` on duplicate IPs. Rows absent from a later poll are retained.

## `dangerous_ips`

| Column | Type | Meaning |
| --- | --- | --- |
| `id` | `BIGINT UNSIGNED` primary key | Internal identifier |
| `ip` | `VARBINARY(16)` unique, not null | Canonical IP address |
| `added_at` | `DATETIME(6)` not null | UTC time the IP entered our dangerous list |

This list is independent of the collector. The policy for adding and removing entries remains to be agreed.

## Migrations

Run `python -m threat_guard.db_setup --apply` after approval to apply pending revisions. Alembic tracks the revision in `alembic_version`. The initial revision creates the two tables and expects them not to exist already. Review any pre-existing tables before applying it. MySQL DDL can commit independently of the surrounding transaction.

To inspect the initial SQL offline, run `python -m alembic upgrade head --sql`.

## Future work

Public blacklist provider selection, reputation policy, historical events, Cloudflare synchronization and retention remain open decisions. Add schema changes through new Alembic revisions after review.

## Connection security

Use credentials from `.env` or environment variables without logging their values. Configure `DB_SSL_CA` with the trusted CA file. PyMySQL is configured to require TLS and verify the server certificate and hostname.
