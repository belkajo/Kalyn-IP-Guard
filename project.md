# Kalyn Threat Guard

## Purpose

Centralize local IP ban observations and independent reputation checks, then synchronize confirmed malicious IPs to a rolling Cloudflare custom IP list. Run background processing on worker host and keep the HAProxy request path independent of external services.

## Existing infrastructure

- HAProxy host runs pfSense and HAProxy. The `public-https` stick table records ban expiry and strikes. Active bans with at least five strikes qualify for collection.
- A restricted `collector` SSH account can run `/usr/local/bin/collect-bans`. The developer reports that key authentication and the command have been tested from worker host.
- MySQL Router at `host.example.invalid:6446` provides read/write access to the existing MySQL 8.4 cluster. The developer specifies TLS for database connections.
- Cloudflare and the existing Loki, Grafana and Prometheus infrastructure are available. Valkey is outside the current scope.

## Components

Python is the agreed implementation language. The developer has prepared a local `.venv`.

The initial implementation provides synchronous SQLAlchemy models, an Alembic migration for MySQL and a one-shot HAProxy collector. Scheduling, external reputation checks and Cloudflare synchronization remain future work. See the [user guide](README.md) for commands.

1. A worker host collector queries the HAProxy script about every five minutes, validates and normalizes IPs, and distinguishes an empty table from a failed query.
2. MySQL stores current IP state and historical changes.
3. A reputation checker queries AbuseIPDB within its quota. Cloudflare eligibility requires both a qualifying local ban and independent confirmation. No abuse reports are submitted automatically.
4. A synchronizer manages a rolling Cloudflare IP list, verifies asynchronous operations and preserves history in MySQL.

See [architecture discussion](docs/architecture.md) for proposals and decisions still needed, and the [database schema proposal](docs/database/schema.md) for the proposed tables.

## Change boundaries

Implement and test one component at a time. Discuss architecture and schema with the developer before proceeding. Creating databases, installing packages, modifying production infrastructure or changing Cloudflare configuration requires explicit developer approval.
