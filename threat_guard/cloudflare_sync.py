"""Reconcile and synchronize the managed Cloudflare IP list."""

import ipaddress
import json
import os
from pathlib import Path
import tempfile
import time

from sqlalchemy import bindparam, select, update

from .cloudflare_client import CloudflareError, CloudflareRejected
from .collect import collection_lock
from .models import BlockedIp, DangerousIp


def canonical_ip(value):
    try:
        address = ipaddress.ip_address(value)
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        return address
    except ValueError:
        raise CloudflareError('Invalid IP in Cloudflare list') from None


def remote_items(client):
    items = {}
    ids = set()
    for item in client.list_items():
        address = canonical_ip(item['ip']).packed
        item_id = item['id']
        if not item_id or address in items or item_id in ids:
            raise CloudflareError('Duplicate or invalid Cloudflare list item')
        items[address] = item_id
        ids.add(item_id)
    return items


def read_state(path):
    if not path.exists():
        return None
    try:
        value = json.loads(path.read_text(encoding='utf-8'))
        if not isinstance(value, dict):
            raise ValueError
        return value
    except (OSError, ValueError):
        raise CloudflareError('Invalid Cloudflare synchronization state') from None


def write_state(path, value):
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent,
                                         delete=False) as handle:
            temporary = Path(handle.name)
            json.dump(value, handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        sync_directory(path.parent)
    finally:
        if temporary:
            temporary.unlink(missing_ok=True)


def sync_directory(directory):
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def clear_state(path):
    path.unlink(missing_ok=True)
    sync_directory(path.parent)


def reconcile_membership(engine, items):
    blocked = BlockedIp.__table__
    with engine.begin() as connection:
        # Read all locally tracked rows before updating their last confirmed IDs.
        rows = connection.execute(select(blocked.c.id, blocked.c.ip,
                                         blocked.c.cloudflare_item_id)).all()
        known = set()
        changes = []
        for row in rows:
            address = bytes(row.ip)
            known.add(address)
            item_id = items.get(address)
            if item_id != row.cloudflare_item_id:
                changes.append({'_row_id': row.id, '_item_id': item_id})
        statement = update(blocked).where(blocked.c.id == bindparam('_row_id')).values(
            cloudflare_item_id=bindparam('_item_id'))
        for start in range(0, len(changes), 500):
            connection.execute(statement, changes[start:start + 500])
    return len(set(items) - known)


def finish_operation(engine, client, pending):
    blocked = BlockedIp.__table__
    kind, values = pending['kind'], pending['values']
    if kind == 'delete':
        with engine.begin() as connection:
            for start in range(0, len(values), 500):
                connection.execute(update(blocked).where(
                    blocked.c.cloudflare_item_id.in_(values[start:start + 500])
                ).values(cloudflare_item_id=None))
    elif kind == 'add':
        items = remote_items(client)
        addresses = [canonical_ip(ip).packed for ip in values]
        if any(address not in items for address in addresses):
            raise CloudflareError('Completed additions are not yet visible in the list')
        statement = update(blocked).where(blocked.c.ip == bindparam('_address')).values(
            cloudflare_item_id=bindparam('_item_id'))
        rows = [{'_address': address, '_item_id': items[address]} for address in addresses]
        with engine.begin() as connection:
            for start in range(0, len(rows), 500):
                connection.execute(statement, rows[start:start + 500])
    else:
        raise CloudflareError('Invalid pending Cloudflare operation')


def resume_operation(engine, client, path):
    pending = read_state(path)
    if pending is None:
        return
    if not isinstance(pending.get('values'), list) or pending.get('kind') not in ('add', 'delete'):
        raise CloudflareError('Invalid pending Cloudflare operation')
    operation_id = pending.get('operation_id')
    if not operation_id:
        # A GET cannot prove that a submission whose response was lost has finished.
        raise CloudflareError('Uncertain Cloudflare submission; inspect the pending state and '
                              'Cloudflare before manually resolving it')
    deadline = time.monotonic() + 120
    while True:
        status = client.operation_status(operation_id)
        if status == 'completed':
            finish_operation(engine, client, pending)
            clear_state(path)
            return
        if status == 'failed':
            clear_state(path.parent / 'reconciled.json')
            clear_state(path)
            raise CloudflareError('Cloudflare bulk operation failed')
        if status not in ('pending', 'running'):
            raise CloudflareError('Invalid Cloudflare operation status')
        if time.monotonic() >= deadline:
            raise CloudflareError('Cloudflare operation is still pending')
        time.sleep(5)


def submit_operation(engine, client, path, kind, values):
    pending = {'kind': kind, 'values': values, 'operation_id': None}
    write_state(path, pending)
    try:
        operation_id = client.delete_items(values) if kind == 'delete' else client.add_items(values)
    except CloudflareRejected:
        clear_state(path)
        raise
    if not operation_id:
        raise CloudflareError('Cloudflare submission did not return an operation ID')
    pending['operation_id'] = operation_id
    write_state(path, pending)
    resume_operation(engine, client, path)


def reconcile_cloudflare(engine, client, state_dir):
    """Refresh local membership only after a complete successful remote read."""
    directory = Path(state_dir)
    with collection_lock(directory, 'cloudflare.lock'):
        resume_operation(engine, client, directory / 'pending.json')
        items = remote_items(client)
        unknown = reconcile_membership(engine, items)
        write_state(directory / 'reconciled.json', {'unknown_items': unknown})
        return {'items': len(items), 'unknown_items': unknown}


def sync_cloudflare(engine, client, state_dir):
    """Apply differences from the newest 10,000 dangerous IPs."""
    directory = Path(state_dir)
    with collection_lock(directory, 'cloudflare.lock'):
        pending = directory / 'pending.json'
        resume_operation(engine, client, pending)
        snapshot = read_state(directory / 'reconciled.json')
        if snapshot is None:
            unknown = reconcile_membership(engine, remote_items(client))
            write_state(directory / 'reconciled.json', {'unknown_items': unknown})
        else:
            unknown = snapshot.get('unknown_items')
        if unknown != 0:
            raise CloudflareError('Cloudflare contains IPs missing from blocked_ips; reconcile first')
        blocked, dangerous = BlockedIp.__table__, DangerousIp.__table__
        with engine.connect() as connection:
            desired = {bytes(row.ip) for row in connection.execute(
                select(blocked.c.ip).select_from(dangerous.join(
                    blocked, dangerous.c.blocked_ip_id == blocked.c.id
                )).order_by(dangerous.c.added_at.desc(), dangerous.c.id.desc()).limit(10000))}
            current = {bytes(row.ip): row.cloudflare_item_id for row in connection.execute(
                select(blocked.c.ip, blocked.c.cloudflare_item_id).where(
                    blocked.c.cloudflare_item_id.is_not(None)))}
        delete_ids = sorted(current[ip] for ip in current.keys() - desired)
        add_ips = [str(ipaddress.ip_address(ip)) for ip in sorted(desired - current.keys())]
        if delete_ids:
            submit_operation(engine, client, pending, 'delete', delete_ids)
        if add_ips:
            submit_operation(engine, client, pending, 'add', add_ips)
        return {'deleted': len(delete_ids), 'added': len(add_ips)}
