# Kalyn Threat Guard

## Purpose

Centralize local IP ban observations and independent reputation checks, then synchronize confirmed malicious IPs to a rolling Cloudflare custom IP list. Run background processing on the worker host and keep the HAProxy request path independent of external services.

## Existing infrastructure

- A HAProxy host exposes qualifying bans through a restricted SSH command. The collector reads the command and connection details from configuration.
- An existing MySQL 8.4 cluster is accessed through a TLS-enabled router.
- Cloudflare and existing monitoring infrastructure are available.

## Components

Python is the agreed implementation language. The developer has prepared a local `.venv`.

The implementation provides synchronous SQLAlchemy models, Alembic migrations for MySQL, a one-shot HAProxy collector, an AbuseIPDB checker and a dangerous-list update command. A five-minute cron example is documented. Historical event logging and Cloudflare synchronization remain future work. See the [user guide](README.md) for commands.

1. The worker collector queries the HAProxy script, validates and normalizes IPs, and distinguishes an empty response from a failed query. Periodic scheduling is planned.
2. MySQL stores first and last qualifying observations and the latest reputation result in `blocked_ips`. Individual events are not yet recorded.
3. The reputation checker queries AbuseIPDB and respects rate-limit pauses. No abuse reports are submitted automatically.
4. The dangerous-list command maintains `dangerous_ips` using scores in `blocked_ips`. Cloudflare synchronization remains planned.

See the [architecture discussion](docs/architecture.md) for proposals and decisions still needed, and the [database schema](docs/database/schema.md) for the implemented tables and migration history.

## Change boundaries

Implement and test one component at a time. Discuss architecture and schema with the developer before proceeding. Creating databases, installing packages, modifying production infrastructure or changing Cloudflare configuration requires explicit developer approval.
