# Kalyn Threat Guard

Collect qualifying HAProxy bans on worker host and retain them in MySQL. The current collector updates `blocked_ips` only. The separate `dangerous_ips` table is reserved for the independently maintained list.

## Installation

Use the project's Python virtual environment. The project uses synchronous SQLAlchemy 2, Alembic and PyMySQL.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

Configure `.env` in the project root or supply environment variables. Environment variables take precedence. The simple `.env` reader supports `KEY=value` and optional surrounding quotes, without variable expansion. Protect the file with mode `600`.

| Setting | Purpose |
| --- | --- |
| `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER` | Existing MySQL database connection |
| `DE_PASS` | Existing password setting name |
| `DB_SSL_CA` | Path to the trusted CA certificate for MySQL |
| `SSH_KEY_PATH` | Absolute path to the dedicated SSH private key on worker host |

The MySQL connection requires TLS, certificate verification and a matching server hostname. The HAProxy host host key must already be trusted in the running user's SSH `known_hosts` file. The private key stays in its own protected file.

## Usage

After explicit approval to create tables in the configured existing database, run

```sh
.venv/bin/python -m threat_guard.db_setup --apply
```

This runs pending Alembic migrations and records the revision in `alembic_version`. It does not create a database. The initial migration expects the two application tables not to exist already. Existing tables without an Alembic revision require a separate review before migration. MySQL DDL may commit each table independently.

To inspect the initial migration SQL without connecting to MySQL, run

```sh
.venv/bin/python -m alembic upgrade head --sql
```

To query HAProxy host without writing to MySQL, run

```sh
.venv/bin/python -m threat_guard.collect --dry-run
```

To collect and update the configured database, run

```sh
.venv/bin/python -m threat_guard.collect
```

The collector preserves the first observation time and updates the last observation time for existing IPs. It leaves absent IPs and `dangerous_ips` unchanged. A failed SSH query or invalid response causes no database writes. Overlapping local runs are rejected.

An offline capture can be parsed with

```sh
.venv/bin/python -m threat_guard.collect --input-file capture.txt --dry-run
```

Run offline tests with

```sh
.venv/bin/python -m unittest discover -s tests/unit -v
.venv/bin/python -m unittest discover -s tests/qa -v
```

See [project overview](project.md) and [database schema](docs/database/schema.md) for the design and future phases.
