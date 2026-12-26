# MySQL schema

The Alembic revisions define two application tables in the configured existing MySQL 8.4 database. The SQLAlchemy models live in `threat_guard/models.py`. The live database state is not established by these files.

## `blocked_ips`

| Column | Type | Meaning |
| --- | --- | --- |
| `id` | `BIGINT UNSIGNED` primary key | Internal identifier |
| `ip` | `VARBINARY(16)` unique, not null | Canonical IP address |
| `first_seen_at` | `DATETIME(6)` not null | First qualifying observation |
| `last_seen_at` | `DATETIME(6)` not null | Most recent qualifying observation |
| `abuseipdb_score` | `TINYINT UNSIGNED` nullable | Last successful AbuseIPDB score, 0–100 |
| `abuseipdb_checked_at` | `DATETIME(6)` nullable | Time of last successful AbuseIPDB check |
| `cloudflare_item_id` | `VARCHAR(32)` nullable | Last confirmed item ID in the managed Cloudflare list, or NULL if absent |

IPv4 is stored as four bytes and IPv6 as sixteen. IPv4-mapped IPv6 is normalized to IPv4 before writing. Timestamps are UTC. The collector updates only `last_seen_at` on duplicate IPs. Rows absent from a later poll are retained.

## `dangerous_ips`

| Column | Type | Meaning |
| --- | --- | --- |
| `id` | `BIGINT UNSIGNED` primary key | Internal identifier |
| `blocked_ip_id` | `BIGINT UNSIGNED` unique, not null, foreign key | Reference to `blocked_ips.id` |
| `added_at` | `DATETIME(6)` not null | UTC time added or a newer local observation time |

The update command first removes dangerous entries whose linked score is below 80 or NULL. It retains entries with score 80, then promotes new entries with scores strictly above 80. Existing entries advance `added_at` only when `last_seen_at` is newer. The IP is read through the foreign key to `blocked_ips`, which is never deleted by this command.

## Migrations

Run `python -m threat_guard.db_setup --apply` after approval to apply pending revisions. Alembic tracks the revision in `alembic_version`. The initial revision creates the two tables and expects them not to exist already. Review any pre-existing tables before applying it. MySQL DDL can commit independently of the surrounding transaction.

Revision `0002_abuseipdb` adds the two nullable AbuseIPDB columns and a score range constraint. Revision `0003_remove_public_blacklist` removes the unused public blacklist columns. Its downgrade recreates nullable columns but cannot recover their former values. Back up any needed data before applying the revision.

Revision `0004_link_dangerous_ips` matches existing dangerous IPs to blocked IPs, preserves IDs and timestamps, and replaces the redundant IP column with a unique foreign key. It stops before destructive DDL if any row has no match. The downgrade reconstructs IP bytes through the foreign key. MySQL DDL can partially commit, so back up first and pause writers during the migration. Inspect the schema before retrying an interrupted migration.

Revision `0005_cloudflare_item_id` adds the nullable Cloudflare item ID to `blocked_ips`. Existing rows start with NULL. Run the [Cloudflare reconciliation](../cloudflare/synchronization.md) after migration to populate the field. Downgrading removes these local IDs.

To inspect the SQL for all migrations offline, run `python -m alembic upgrade head --sql`.

## Future work

Individual historical events and retention remain open decisions. The checker confirms scores of at least 80, while the dangerous-list command promotes new entries only above 80. Successful checks are due for refresh after seven days. Add schema changes through new Alembic revisions after review.

## Connection security

Use credentials from `.env` or environment variables without logging their values. Configure `DB_SSL_CA` with the trusted CA file. PyMySQL is configured to require TLS and verify the server certificate and hostname.
