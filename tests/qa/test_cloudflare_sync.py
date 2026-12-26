"""Offline acceptance tests for Cloudflare reconciliation and synchronization.

Run from the project root with
    .venv/bin/python -m unittest discover -s tests/qa -p test_cloudflare_sync.py -v

The public Python entry points receive a temporary SQLite engine, a fake
Cloudflare client, and a temporary state directory. No credentials are used.
"""

from datetime import datetime, timedelta
import importlib.util
import ipaddress
from pathlib import Path
import tempfile
import threading
import unittest


HAS_DEPS = importlib.util.find_spec("sqlalchemy") is not None


class FakeCloudflare:
    """Apply writes only on completion, and reject overlapping operations."""

    def __init__(self, entries=()):
        self.items = {ip: item_id for ip, item_id in entries}
        self.events = []
        self.pending = {}
        self.finished = {}
        self.sequence = 100
        self.fail_read = False
        self.interrupt_poll = False
        self.fail_operation = False

    def list_items(self):
        self.events.append(("list",))
        if self.fail_read:
            raise OSError("simulated list failure")
        return [{"ip": ip, "id": item_id} for ip, item_id in self.items.items()]

    def _submit(self, kind, values):
        if self.pending:
            raise AssertionError("submitted while another operation is pending")
        values = tuple(values)
        self.sequence += 1
        operation_id = f"{self.sequence:032x}"
        self.events.append((kind, values))
        self.pending[operation_id] = (kind, values)
        return operation_id

    def delete_items(self, ids):
        return self._submit("delete", ids)

    def add_items(self, ips):
        return self._submit("add", ips)

    def operation_status(self, operation_id):
        self.events.append(("poll", operation_id))
        if operation_id in self.finished:
            return self.finished[operation_id]
        if self.interrupt_poll:
            self.interrupt_poll = False
            raise OSError("simulated interruption while polling")
        if self.fail_operation:
            self.pending.pop(operation_id)
            self.finished[operation_id] = "failed"
            return "failed"
        kind, values = self.pending.pop(operation_id)
        if kind == "delete":
            for item_id in values:
                ip = next(ip for ip, value in self.items.items() if value == item_id)
                del self.items[ip]
        else:
            for ip in values:
                self.sequence += 1
                self.items[ip] = f"{self.sequence:032x}"
        self.events.append(("completed", operation_id))
        self.finished[operation_id] = "completed"
        return "completed"


@unittest.skipUnless(HAS_DEPS, "SQLAlchemy is required")
class CloudflareSyncTests(unittest.TestCase):
    def setUp(self):
        import sqlalchemy as sa

        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = Path(self.tmp.name) / "state"
        self.state.mkdir()
        self.engine = sa.create_engine(f"sqlite:///{self.tmp.name}/test.sqlite")
        self.addCleanup(self.engine.dispose)
        meta = sa.MetaData()
        self.blocked = sa.Table("blocked_ips", meta,
            sa.Column("id", sa.Integer, primary_key=True),
            sa.Column("ip", sa.LargeBinary, nullable=False, unique=True),
            sa.Column("first_seen_at", sa.DateTime, nullable=False),
            sa.Column("last_seen_at", sa.DateTime, nullable=False),
            sa.Column("abuseipdb_score", sa.Integer),
            sa.Column("abuseipdb_checked_at", sa.DateTime),
            sa.Column("cloudflare_item_id", sa.String(32)))
        self.dangerous = sa.Table("dangerous_ips", meta,
            sa.Column("id", sa.Integer, primary_key=True),
            sa.Column("blocked_ip_id", sa.Integer, sa.ForeignKey("blocked_ips.id"), unique=True),
            sa.Column("added_at", sa.DateTime, nullable=False))
        meta.create_all(self.engine)
        self.now = datetime(2030, 1, 1)

    def seed(self, ip, item_id=None, dangerous=False, age=0):
        with self.engine.begin() as conn:
            result = conn.execute(self.blocked.insert().values(
                ip=ipaddress.ip_address(ip).packed, first_seen_at=self.now,
                last_seen_at=self.now, abuseipdb_score=95, cloudflare_item_id=item_id))
            key = result.inserted_primary_key[0]
            if dangerous:
                conn.execute(self.dangerous.insert().values(
                    blocked_ip_id=key, added_at=self.now - timedelta(seconds=age)))
        return key

    def flags(self):
        import sqlalchemy as sa

        with self.engine.connect() as conn:
            return {str(ipaddress.ip_address(ip)): item_id for ip, item_id in conn.execute(
                sa.select(self.blocked.c.ip, self.blocked.c.cloudflare_item_id))}

    def sync(self, client):
        from threat_guard.cloudflare_sync import sync_cloudflare

        return sync_cloudflare(self.engine, client, self.state)

    def reconcile(self, client):
        from threat_guard.cloudflare_sync import reconcile_cloudflare

        return reconcile_cloudflare(self.engine, client, self.state)

    def test_daily_reconciliation_uses_remote_membership(self):
        self.seed("192.0.2.1", "a" * 32)
        self.seed("192.0.2.2", None, dangerous=True)
        self.seed("2001:db8::1", "c" * 32)
        client = FakeCloudflare([("192.0.2.2", "b" * 32)])
        self.reconcile(client)
        self.assertEqual(self.flags(), {"192.0.2.1": None, "192.0.2.2": "b" * 32,
                                        "2001:db8::1": None})
        self.assertFalse(any(event[0] in ("delete", "add") for event in client.events))

    def test_delete_completes_before_add_and_only_differences_are_sent(self):
        # The first record no longer has a dangerous_ips row, but retains its ID.
        self.seed("192.0.2.1", "a" * 32)
        self.seed("192.0.2.2", "b" * 32, dangerous=True)
        self.seed("2001:db8::1", None, dangerous=True)
        client = FakeCloudflare([("192.0.2.1", "a" * 32), ("192.0.2.2", "b" * 32)])
        self.sync(client)
        actions = [event for event in client.events if event[0] in ("delete", "add", "completed")]
        self.assertEqual([event[0] for event in actions], ["delete", "completed", "add", "completed"])
        self.assertEqual(set(actions[0][1]), {"a" * 32})
        self.assertEqual(set(actions[2][1]), {"2001:db8::1"})
        self.assertEqual(self.flags()["192.0.2.1"], None)
        self.assertEqual(self.flags()["192.0.2.2"], "b" * 32)
        self.assertEqual(self.flags()["2001:db8::1"], client.items["2001:db8::1"])

    def test_unchanged_sync_has_no_cloudflare_writes(self):
        self.seed("192.0.2.1", "a" * 32, dangerous=True)
        client = FakeCloudflare([("192.0.2.1", "a" * 32)])
        self.sync(client)
        self.assertFalse(any(event[0] in ("delete", "add") for event in client.events))

    def test_failed_reconciliation_read_preserves_local_membership(self):
        self.seed("192.0.2.1", "a" * 32, dangerous=True)
        client = FakeCloudflare([("192.0.2.1", "a" * 32)])
        client.fail_read = True
        try:
            self.reconcile(client)
        except OSError:
            pass
        self.assertEqual(self.flags()["192.0.2.1"], "a" * 32)
        self.assertFalse(any(event[0] in ("delete", "add") for event in client.events))

    def test_pending_delete_is_recovered_before_new_writes(self):
        self.seed("192.0.2.1", "a" * 32)
        self.seed("192.0.2.2", None, dangerous=True)
        client = FakeCloudflare([("192.0.2.1", "a" * 32)])
        client.interrupt_poll = True
        try:
            self.sync(client)
        except OSError:
            pass
        self.assertEqual(self.flags()["192.0.2.1"], "a" * 32)
        self.assertIsNone(self.flags()["192.0.2.2"])
        self.assertEqual(len(client.pending), 1)
        self.sync(client)
        self.assertFalse(client.pending)
        self.assertEqual(len([e for e in client.events if e[0] == "delete"]), 1)
        self.assertIsNone(self.flags()["192.0.2.1"])
        self.assertEqual(self.flags()["192.0.2.2"], client.items["192.0.2.2"])

    def test_failed_delete_does_not_clear_flags_or_start_add(self):
        self.seed("192.0.2.1", "a" * 32)
        self.seed("192.0.2.2", None, dangerous=True)
        client = FakeCloudflare([("192.0.2.1", "a" * 32)])
        client.fail_operation = True
        try:
            self.sync(client)
        except (RuntimeError, OSError):
            pass
        self.assertEqual(self.flags()["192.0.2.1"], "a" * 32)
        self.assertIsNone(self.flags()["192.0.2.2"])
        self.assertFalse(any(event[0] == "add" for event in client.events))

    def test_add_does_not_set_id_before_completion(self):
        self.seed("192.0.2.1", dangerous=True)
        client = FakeCloudflare()
        client.interrupt_poll = True
        try:
            self.sync(client)
        except OSError:
            pass
        self.assertIsNone(self.flags()["192.0.2.1"])
        self.assertEqual(len(client.pending), 1)
        self.sync(client)
        self.assertEqual(len([e for e in client.events if e[0] == "add"]), 1)
        self.assertEqual(self.flags()["192.0.2.1"], client.items["192.0.2.1"])

    def test_overlapping_runs_do_not_submit_a_second_operation(self):
        self.seed("192.0.2.1", dangerous=True)
        entered = threading.Event()
        release = threading.Event()
        errors = []

        class BlockingCloudflare(FakeCloudflare):
            def _submit(self, kind, values):
                self.events.append(("attempt", kind))
                return super()._submit(kind, values)

            def operation_status(self, operation_id):
                entered.set()
                if not release.wait(10):
                    raise RuntimeError("test polling timeout")
                return super().operation_status(operation_id)

        client = BlockingCloudflare()

        def run_sync():
            try:
                self.sync(client)
            except Exception as error:
                errors.append(error)

        first = threading.Thread(target=run_sync)
        second = threading.Thread(target=run_sync)
        first.start()
        try:
            self.assertTrue(entered.wait(5), "first run did not reach polling")
            second.start()
            second.join(0.3)
            self.assertEqual(len([e for e in client.events if e[0] == "attempt"]), 1)
        finally:
            release.set()
            first.join(10)
            if second.ident is not None:
                second.join(10)
        self.assertFalse(first.is_alive())
        self.assertFalse(second.is_alive())
        self.assertEqual(self.flags()["192.0.2.1"], client.items["192.0.2.1"])

    def test_top_10000_uses_added_at_and_id_tiebreaker(self):
        base = int(ipaddress.IPv4Address("10.0.0.1"))
        rows = []
        dangerous = []
        for i in range(10001):
            key = i + 1
            rows.append({"id": key, "ip": ipaddress.IPv4Address(base + i).packed,
                         "first_seen_at": self.now, "last_seen_at": self.now,
                         "abuseipdb_score": 95})
            dangerous.append({"id": key, "blocked_ip_id": key,
                              "added_at": self.now + timedelta(seconds=1 if i == 0 else 0)})
        with self.engine.begin() as conn:
            conn.execute(self.blocked.insert(), rows)
            conn.execute(self.dangerous.insert(), dangerous)
        client = FakeCloudflare()
        self.sync(client)
        self.assertEqual(len(client.items), 10000)
        self.assertIn(str(ipaddress.IPv4Address(base)), client.items)
        self.assertNotIn(str(ipaddress.IPv4Address(base + 1)), client.items)


if __name__ == "__main__":
    unittest.main()
