# Offline acceptance tests

From the project root, after the collector and setup modules are implemented, run

```sh
.venv/bin/python -m unittest discover -s tests/qa -v
```

The collector tests pass captured HAProxy responses to `threat_guard.collect` with `--dry-run`. They expect a JSON array of unique normalized IP strings on stdout, exit status 0 for valid input including an empty table, and a nonzero status for malformed responses. They also check expiry and strike filtering and the setup command's help output.

The migration tests run `python -m alembic upgrade head --sql` in a temporary copy without `.env` or database credentials. They check the MySQL table definitions, unique IP constraints and Alembic revision tracking. They also check that the setup wrapper requires `--apply`. Python socket connections are blocked in the temporary subprocesses. Migration tests require Alembic, SQLAlchemy and PyMySQL and are skipped if these dependencies are unavailable. No live database or SSH connection is needed.

## Further verification

Use an isolated SSH stub to verify that a failed SSH command returns failure without writing any database rows. Verify repeated upserts preserve `first_seen_at` and update `last_seen_at`, and that setup can run twice without changing existing rows. These checks require the implemented SSH and database interfaces or a separately approved disposable MySQL instance. The CLI tests do not establish these database guarantees.
