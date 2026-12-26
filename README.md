# Kalyn Threat Guard

Collect qualifying HAProxy bans, check their AbuseIPDB reputation and synchronize the newest dangerous IPs to a managed Cloudflare list. Background commands run on the worker host.

## Installation

Use Python 3.10 or newer on Linux. The project uses synchronous SQLAlchemy 2, Alembic and PyMySQL. The worker also needs the system `ssh` client.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

For a new installation, copy `.env.example` to `.env` and configure it in the project root, or supply environment variables. Environment variables take precedence. The simple `.env` reader supports `KEY=value` and optional surrounding quotes, without variable expansion. Protect the file with `chmod 600 .env`.

| Setting | Purpose |
| --- | --- |
| `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER` | Existing MySQL database connection |
| `DB_PASS` | MySQL database password |
| `DB_SSL_CA` | Path to the trusted CA certificate for MySQL |
| `SSH_HOST` | HAProxy host reachable over SSH |
| `SSH_USER` | Restricted SSH account |
| `SSH_REMOTE_COMMAND` | Authorized remote command that returns the HAProxy table |
| `SSH_KEY_PATH` | Absolute path to the dedicated SSH private key |
| `ABUSEIPDB_API_KEY` | AbuseIPDB API key for reputation checks |
| `CLOUDFLARE_ACCOUNT_ID`, `CLOUDFLARE_LIST_ID` | Existing dedicated Cloudflare IP list |
| `CLOUDFLARE_API_TOKEN` | Scoped token with Account Filter Lists Edit permission |

For an existing global API key, set `CLOUDFLARE_API_KEY` and
`CLOUDFLARE_API_EMAIL` instead. Without an email, `CLOUDFLARE_API_KEY` is
treated as a bearer token. Prefer a scoped token.

The MySQL connection requires TLS, certificate verification and a matching server hostname. The remote host key must already be trusted in the running user's SSH `known_hosts` file. The private key stays in its own protected file.

## Usage

From the project root, after approval to apply migrations to the configured existing database, run

```sh
.venv/bin/python -m threat_guard.db_setup --apply
```

This runs pending Alembic migrations and records the revision in `alembic_version`. It does not create a database. The initial migration expects the two application tables not to exist already. Existing tables without an Alembic revision require a separate review before migration. MySQL DDL may commit each table independently.

Revision `0003_remove_public_blacklist` drops the unused public blacklist fields. Their values cannot be recovered by downgrading. Back up any needed values before applying it. AbuseIPDB fields are retained.

Revision `0004_link_dangerous_ips` links existing dangerous entries to blocked IPs. Unmatched entries stop the migration before destructive changes. Back up and pause writers before applying it because MySQL DDL can partially commit.

Revision `0005_cloudflare_item_id` adds the nullable local Cloudflare item ID.
Apply it before running either Cloudflare command.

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

After migration, reserve the configured Cloudflare list exclusively for Kalyn and reconcile it first

```sh
.venv/bin/python -m threat_guard.reconcile_cloudflare
```

Then synchronize the newest 10,000 dangerous IPs

```sh
.venv/bin/python -m threat_guard.sync_cloudflare
```

The sync deletes obsolete items before adding new ones and waits for each bulk
operation. It updates local IDs only after confirmation. Both commands share a
lock and persistent state under `~/.local/state/kalyn-threat-guard/cloudflare/`.
The first sync can remove every item if the desired list is empty. Review the
list and intended ownership before running it. Unknown remote IPs stop
synchronization until resolved. See the
[synchronization plan](docs/cloudflare/synchronization.md) for recovery and rollout.
Configure any WAF Block rule separately after review. It can reference the
list by name with `ip.src in $list_name`.

While collecting, `~/.local/state/kalyn-threat-guard/collect.lock` exists. It is removed on normal exit, exceptions and SIGTERM. After SIGKILL or a crash, the next run recovers the stale marker. The state directory remains in place and is used to guard the lock safely.

An offline capture can be parsed with

```sh
.venv/bin/python -m threat_guard.collect --input-file capture.txt --dry-run
```

## Scheduling

After deployment approval, add these example cron entries for the same worker user. Collection, reputation checks and dangerous-list updates run every five minutes, reconciliation daily, and synchronization hourly. Replace the project path with the absolute deployment path.

```cron
*/5 * * * * cd /path/to/kalyn-threat-guard && .venv/bin/python -m threat_guard.collect
1-59/5 * * * * cd /path/to/kalyn-threat-guard && .venv/bin/python -m threat_guard.check_reputation
2-59/5 * * * * cd /path/to/kalyn-threat-guard && .venv/bin/python -m threat_guard.update_dangerous
17 3 * * * cd /path/to/kalyn-threat-guard && .venv/bin/python -m threat_guard.reconcile_cloudflare
7 * * * * cd /path/to/kalyn-threat-guard && .venv/bin/python -m threat_guard.sync_cloudflare
```

Each command rejects overlapping runs of itself. The Cloudflare commands also
share a lock. The staggered times allow the next cycle to pick up results from a
longer run. The updater uses the latest successfully stored scores, including
when a check fails. Monitor command output and nonzero exit statuses. Enable
cron only after the deployment and list ownership have been reviewed.

## Offline tests

Run offline tests with

```sh
.venv/bin/python -m unittest discover -s tests/unit -v
.venv/bin/python -m unittest discover -s tests/qa -v
```

See [project overview](project.md) and [database schema](docs/database/schema.md) for the design and future phases.
