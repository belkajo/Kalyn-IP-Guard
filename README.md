# Kalyn Threat Guard

Collect qualifying HAProxy bans on the worker host and check their AbuseIPDB reputation. The collector and checker update `blocked_ips` only. A separate command maintains `dangerous_ips` using the stored scores.

## Installation

Use the project's Python virtual environment. The project uses synchronous SQLAlchemy 2, Alembic and PyMySQL.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

Copy `.env.example` to `.env` and configure it in the project root, or supply environment variables. Environment variables take precedence. The simple `.env` reader supports `KEY=value` and optional surrounding quotes, without variable expansion. Protect the file with mode `600`.

| Setting | Purpose |
| --- | --- |
| `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER` | Existing MySQL database connection |
| `DE_PASS` | Existing password setting name |
| `DB_SSL_CA` | Path to the trusted CA certificate for MySQL |
| `SSH_HOST` | HAProxy host reachable over SSH |
| `SSH_USER` | Restricted SSH account |
| `SSH_REMOTE_COMMAND` | Authorized remote command that returns the HAProxy table |
| `SSH_KEY_PATH` | Absolute path to the dedicated SSH private key |
| `ABUSEIPDB_API_KEY` | AbuseIPDB API key for reputation checks |

The MySQL connection requires TLS, certificate verification and a matching server hostname. The remote host key must already be trusted in the running user's SSH `known_hosts` file. The private key stays in its own protected file.

## Usage

After explicit approval to create tables in the configured existing database, run

```sh
.venv/bin/python -m threat_guard.db_setup --apply
```

This runs pending Alembic migrations and records the revision in `alembic_version`. It does not create a database. The initial migration expects the two application tables not to exist already. Existing tables without an Alembic revision require a separate review before migration. MySQL DDL may commit each table independently.

Revision `0003_remove_public_blacklist` drops the unused public blacklist fields. Their values cannot be recovered by downgrading. Back up any needed values before applying it. AbuseIPDB fields are retained.

Revision `0004_link_dangerous_ips` links existing dangerous entries to blocked IPs. Unmatched entries stop the migration before destructive changes. Back up and pause writers before applying it because MySQL DDL can partially commit.

To inspect the SQL for all migrations without connecting to MySQL, run

```sh
.venv/bin/python -m alembic upgrade head --sql
```

To query the HAProxy host without writing to MySQL, run

```sh
.venv/bin/python -m threat_guard.collect --dry-run
```

To collect and update the configured database, run

```sh
.venv/bin/python -m threat_guard.collect
```

The collector preserves the first observation time and updates the last observation time for existing IPs. It leaves absent IPs and `dangerous_ips` unchanged. A failed SSH query or invalid response causes no database writes. Overlapping local runs are rejected.

To check new IPs and refresh successful checks after seven days, run

```sh
.venv/bin/python -m threat_guard.check_reputation
```

The checker stores the score and successful check time. Scores of 80 or higher count as confirmed. It never submits abuse reports or changes `dangerous_ips`. Rate-limit exhaustion pauses checks until the recorded reset time in `~/.local/state/kalyn-threat-guard/reputation/retry_at`. Failed checks leave the prior result unchanged. The checker uses its own lock.

An invalid response for one address is counted as a failure and the checker continues with later addresses unless the quota is exhausted. The command exits with a nonzero status if any responses were invalid.

To promote IPs with an AbuseIPDB score strictly above 80 to the dangerous list, run

```sh
.venv/bin/python -m threat_guard.update_dangerous
```

The command first removes dangerous-list entries whose linked score is below 80 or NULL. Score 80 is retained. It then adds new entries with scores above 80, using the current UTC time. Existing entries update `added_at` only when `last_seen_at` is newer. A score change alone does not update the timestamp. All `blocked_ips` history remains intact.

While collecting, `~/.local/state/kalyn-threat-guard/collect.lock` exists. It is removed on normal exit, exceptions and SIGTERM. After SIGKILL or a crash, the next run recovers the stale marker. The state directory remains in place and is used to guard the lock safely.

An offline capture can be parsed with

```sh
.venv/bin/python -m threat_guard.collect --input-file capture.txt --dry-run
```

## Scheduling

For five-minute runs, add these example cron entries for the worker user after deployment approval. Replace the project path with the absolute deployment path.

```cron
*/5 * * * * cd /path/to/kalyn-threat-guard && .venv/bin/python -m threat_guard.collect
1-59/5 * * * * cd /path/to/kalyn-threat-guard && .venv/bin/python -m threat_guard.check_reputation
2-59/5 * * * * cd /path/to/kalyn-threat-guard && .venv/bin/python -m threat_guard.update_dangerous
```

Each command rejects overlapping runs of itself. The staggered times allow the next cycle to pick up results from a longer run. The updater uses the latest successfully stored scores, including when a check fails. Cloudflare synchronization is the next development phase and is not implemented.

## Offline tests

Run offline tests with

```sh
.venv/bin/python -m unittest discover -s tests/unit -v
.venv/bin/python -m unittest discover -s tests/qa -v
```

See [project overview](project.md) and [database schema](docs/database/schema.md) for the design and future phases.
