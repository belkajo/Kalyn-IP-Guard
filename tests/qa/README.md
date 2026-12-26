# Offline acceptance tests

Cloudflare synchronization acceptance tests are in `test_cloudflare_sync.py`.
After the synchronization module is implemented, run

```sh
.venv/bin/python -m unittest discover -s tests/qa -p test_cloudflare_sync.py -v
```

They use a temporary SQLite database, a temporary state directory and a fake
Cloudflare client. They verify reconciliation, differences, operation ordering,
failure recovery and the 10,000-record limit. They never use live credentials.
The fake client supplies the complete list, so HTTP pagination requires a
separate client-level test.

From the project root, after the collector and setup modules are implemented, run

```sh
.venv/bin/python -m unittest discover -s tests/qa -v
```

The collector tests pass captured HAProxy responses to `threat_guard.collect` with `--dry-run`. They expect a JSON array of unique normalized IP strings on stdout, exit status 0 for valid input including an empty table, and a nonzero status for malformed responses. They also check expiry and strike filtering and the setup command's help output.

The migration tests run `python -m alembic upgrade head --sql` in a temporary copy without `.env` or database credentials. They check the MySQL table definitions, unique IP constraints and Alembic revision tracking. They also check that the setup wrapper requires `--apply`. Python socket connections are blocked in the temporary subprocesses. Migration tests require Alembic, SQLAlchemy and PyMySQL and are skipped if these dependencies are unavailable. No live database or SSH connection is needed.

Lock lifecycle tests use subprocesses and a temporary `HOME`. They check cleanup on normal exit, exceptions and SIGTERM, rejection of concurrent execution, and recovery from a stale lock file after SIGKILL. They call the lock context manager directly without SSH or MySQL access. These tests require a Unix-like system with `flock` and Unix signals.

Reputation policy tests exercise the score threshold of 80 and the seven-day refresh boundary using fixed UTC timestamps. An IP with no successful check is due immediately. The migration tests check the AbuseIPDB additions at revision `0002_abuseipdb` and the subsequent removal of only the two public blacklist columns. They also check that the current model retains the AbuseIPDB fields and excludes the removed fields. These tests do not call AbuseIPDB or MySQL.

The reputation failure tests mock HTTP and database access. A 422 response must skip only that IP without saving a check time, while 401, 403 and service failures stop processing. SSH settings tests mock the SSH process and check `SSH_HOST`, `SSH_USER`, `SSH_REMOTE_COMMAND` and `SSH_KEY_PATH`. Missing or nonexistent key paths must fail before SSH starts. No SSH connection is made.

Dangerous-list tests use an in-memory SQLite fixture to check the strict score threshold above 80 for new entries, duplicate prevention, `added_at` updates and the model's unique foreign key. The command removes entries with scores below 80 or NULL, retains scores of 80 or higher, and leaves blocked IP history untouched. Existing entries with a score of 80 refresh from a newer `last_seen_at`. Cleanup and promotion can be rolled back together. Migration tests use matching and unmatched legacy rows and mock MySQL-specific constraint and removal operations to verify backfill and refusal before destructive DDL. These tests do not replace a MySQL migration test.

## Further verification

Use an isolated SSH stub to verify that a failed SSH command returns failure without writing any database rows. Verify repeated upserts preserve `first_seen_at` and update `last_seen_at`, and that setup can run twice without changing existing rows. These checks require the implemented SSH and database interfaces or a separately approved disposable MySQL instance. The CLI tests do not establish these database guarantees.
