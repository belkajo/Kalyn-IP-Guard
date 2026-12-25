# Architecture discussion

## Proposed processing

Start with a small Python process on worker host, invoked periodically by a systemd timer if available. Use the system SSH client, bounded timeouts and a process lock. Parse only valid records, normalize IPv4-mapped IPv6 to IPv4, and reject expired or insufficient-strike bans. Treat a valid empty response as success. On failure, retain prior state and log the error without treating bans as ended.

Keep collection, reputation checks and Cloudflare synchronization separate in code so each can be tested independently. A single scheduled entry point can coordinate them initially. Do not put network calls in HAProxy's request path.

The collector locks the stable state directory with `flock` and creates `collect.lock` while holding it. It removes the marker on exit and recovers stale markers after an uncatchable termination. Keeping the directory in place prevents competing processes from locking different marker inodes.

The AbuseIPDB checker selects unchecked addresses and successful checks at least seven days old. It records the score and time only after validating the HTTPS response. A score of at least 80 confirms reputation. Rate-limit exhaustion persists a retry time in the checker state directory. The checker never submits reports or modifies the dangerous list.

The dangerous-list update locks candidate blocked rows in a transaction and uses a unique foreign key to avoid duplicates. It removes dangerous entries with scores below 80 or NULL, retains entries with score 80, and promotes new entries with scores above 80. New entries use the current UTC time, while retained entries advance only to a newer local observation. The command preserves blocked history and does not synchronize Cloudflare.

## Proposed storage

The detailed proposal is in [database schema](database/schema.md). No tables have been created.

Review the schema before creating any tables. A starting point is:

- `ip_addresses` holds a unique canonical address, first and last local observation, ban expiry, strikes, latest reputation result and timestamp, and current synchronization state.
- `ip_events` records meaningful observation, verification and synchronization changes with timestamps and relevant details. Retain history after list eviction.
- `sync_operations` records Cloudflare operation IDs, intended changes and completion status so interrupted operations can be reconciled after restart.

Choose the address representation, retention policy and indexes with the developer. Store credentials outside source control and require encrypted MySQL connections with certificate and hostname verification once the CA and router certificate details are established.

## Decisions to discuss

- Database name and permissions, schema details, TLS CA location and whether the router requires a client certificate.
- AbuseIPDB score threshold, acceptable report age, recheck interval and daily request budget. Cache results and honor rate-limit responses.
- When an address ceases to qualify, including how to handle expired local bans and stale or failed reputation checks.
- Cloudflare capacity after accounting for other lists, ownership of the managed list, and FIFO versus last-seen-based eviction.
- Scheduling and deployment on worker host, including whether the developer wants an initial read-only collection test.

## Cloudflare synchronization

Calculate differences against the actual managed list, batch changes, and persist the operation ID before polling for completion. Reconcile after failures or restarts. Do not mark items synchronized until the operation succeeds. Respect account-wide quotas and concurrent bulk-operation limits.
