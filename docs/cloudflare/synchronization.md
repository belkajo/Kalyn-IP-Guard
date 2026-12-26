# Cloudflare synchronization plan

## Scope and decisions

The managed custom IP list belongs to the configured Cloudflare account. Reserve it
for Kalyn. A WAF custom rule can reference its name using
`ip.src in $list_name` with the Block action. The application does not create or
change WAF rules. The rule applies to traffic proxied by Cloudflare.

The Free plan permits 10,000 items across custom lists. The target is the newest
10,000 entries in `dangerous_ips`, ordered by `added_at DESC, id DESC`. The
existing foreign key supplies the IP from `blocked_ips`. The nullable
`blocked_ips.cloudflare_item_id` is the last confirmed remote item ID. Keeping it
on the blocked record preserves membership after a dangerous record is removed.
NULL means no confirmed membership. The local value can become stale between
reconciliations.

## Daily reconciliation

1. Resume any recorded pending operation before changing local state.
2. Read every Cloudflare item, following the pagination cursor with up to 500
   items per page.
3. Validate the complete response and update local item IDs in a transaction.
   Clear IDs for locally known IPs absent from the remote list.
4. Report remote IPs missing from `blocked_ips`. They are preserved, and
   synchronization stops until the discrepancy is resolved. Do not invent local
   observation history for them.

A failed or incomplete read leaves membership unchanged. The first hourly run
also reconciles if no local reconciliation state exists.

## Hourly synchronization

1. Acquire the same local lock as reconciliation and resume any pending operation.
2. Read the desired IPs and locally confirmed memberships.
3. Compute deletions and additions in memory. Skip empty batches.
4. Submit the deletions, persist the operation ID, and poll until completion.
   Clear the corresponding local IDs after success.
5. Submit additions and wait for completion. Read the remote list to obtain the
   new item IDs, then save them locally. A failed read leaves the pending
   operation available for recovery.

Deletion runs first to free capacity. Polling occurs every five seconds for up to
120 seconds per invocation. A timeout preserves the operation ID for the next
run. Cloudflare allows one pending bulk operation per account, so another
application can still cause a rejection. Rate limits and other errors are
reported through a nonzero exit status.

## Recovery and rollout

Both commands use the same state directory under
`~/.local/state/kalyn-threat-guard/cloudflare/`, scoped by account and list ID.
Keep it on persistent local storage and run both commands as the same user.
The pending file is written before submission and updated with the returned
operation ID. A completed operation can be replayed locally after a restart.

If submission succeeded but its response was lost, the pending file may contain
no operation ID. The commands stop in this case. A list read alone cannot prove
that a remote operation has finished. Stop the cron jobs, preserve the pending
file, and verify the remote operation has finished or was rejected using
Cloudflare before moving the pending file aside. Run reconciliation and inspect
the result before resuming the cron jobs. Do not remove pending state while a
remote operation may still be running.

After approval, back up the database, apply the migration, configure a scoped
token, and run reconciliation. Review the intended list ownership and WAF rule
before enabling hourly synchronization. If a remote IP is unknown locally,
resolve its ownership in Cloudflare before retrying reconciliation. No production
changes or live API calls are performed by the offline tests.

Cloudflare references

- [Lists API](https://developers.cloudflare.com/waf/tools/lists/lists-api/)
- [List items](https://developers.cloudflare.com/api/rules/lists/items/methods/list/)
- [Bulk operation status](https://developers.cloudflare.com/api/rules/lists/bulk-operations/methods/get/)
