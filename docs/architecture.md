# Architecture discussion

## Processing

The one-shot Python collector on the worker host uses the system SSH client, bounded timeouts and a process lock. It parses valid records, normalizes IPv4-mapped IPv6 to IPv4, and rejects expired or insufficient-strike bans. A valid empty response succeeds. On failure, the collector retains prior state.

Collection and reputation checks are separate commands. A cron example is provided. Cloudflare synchronization runs separately from HAProxy's request path.

The collector locks the stable state directory with `flock` and creates `collect.lock` while holding it. It removes the marker on exit and recovers stale markers after an uncatchable termination. Keeping the directory in place prevents competing processes from locking different marker inodes.

The AbuseIPDB checker selects unchecked addresses and successful checks at least seven days old. It records the score and time only after validating the HTTPS response. A score of at least 80 confirms reputation. Rate-limit exhaustion persists a retry time in the checker state directory. The checker never submits reports or modifies the dangerous list.

The dangerous-list update locks candidate blocked rows in a transaction and uses a unique foreign key to avoid duplicates. It removes dangerous entries with scores below 80 or NULL, retains entries with score 80, and promotes new entries with scores above 80. New entries use the current UTC time, while retained entries advance only to a newer local observation. The command retains blocked records and does not synchronize Cloudflare.

## Storage

The implemented schema is documented in the [database schema](database/schema.md). `blocked_ips` stores canonical IPs, first and last observations, and the latest successful reputation result. `dangerous_ips` references blocked records through a unique foreign key.

Earlier design discussions used the name `ip_addresses` for a broader address table. The current `blocked_ips` table covers part of that proposal. Per-event history, ban expiry, strikes and synchronization state are not stored in the current model.

An `ip_events` table could record observation, verification and synchronization changes, including after list eviction. It remains a proposal. Cloudflare operation IDs are persisted in a local state file for recovery.

Store credentials outside source control. MySQL connections require TLS with certificate and hostname verification.

## Decisions to discuss

- Database name and permissions, schema details, TLS CA location and whether the router requires a client certificate.
- AbuseIPDB score threshold, acceptable report age, recheck interval and daily request budget. Cache results and honor rate-limit responses.
- When an address ceases to qualify, including how to handle expired local bans and stale or failed reputation checks.
- Cloudflare list ownership and deployment scheduling on the worker host.
- Deployment and scheduling on the worker host.

## Cloudflare synchronization

The [Cloudflare plan](cloudflare/synchronization.md) describes daily reconciliation, hourly differences, operation recovery and rollout. The latest confirmed item ID is stored in `blocked_ips`. The hourly target is the first 10,000 rows ordered by `dangerous_ips.added_at` and ID descending.
