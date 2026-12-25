"""Exercise the 0004 data migration with SQLite and mocked MySQL DDL operations."""

from contextlib import ExitStack
from datetime import datetime
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
HAS_DEPS = all(importlib.util.find_spec(name) for name in ("sqlalchemy", "alembic"))


@unittest.skipUnless(HAS_DEPS, "SQLAlchemy and Alembic are required")
class DangerousMigrationTests(unittest.TestCase):
    def setUp(self):
        import sqlalchemy as sa

        self.engine = sa.create_engine("sqlite:///:memory:")
        self.addCleanup(self.engine.dispose)
        self.connection = self.engine.connect()
        self.addCleanup(self.connection.close)
        self.connection.exec_driver_sql("CREATE TABLE blocked_ips (id INTEGER PRIMARY KEY, ip BLOB UNIQUE)")
        self.connection.exec_driver_sql(
            "CREATE TABLE dangerous_ips (id INTEGER PRIMARY KEY, ip BLOB UNIQUE, added_at DATETIME NOT NULL)")
        self.connection.exec_driver_sql("INSERT INTO blocked_ips (id, ip) VALUES (?, ?)", (7, b"\xc0\x00\x02\x01"))
        self.connection.exec_driver_sql("INSERT INTO dangerous_ips (id, ip, added_at) VALUES (?, ?, ?)",
                                         (3, b"\xc0\x00\x02\x01", "2029-01-01 12:00:00"))
        self.connection.commit()
        files = list((ROOT / "migrations/versions").glob("0004*.py"))
        self.assertEqual(len(files), 1, "Expected one 0004 revision")
        spec = importlib.util.spec_from_file_location("qa_revision_0004", files[0])
        self.revision = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.revision)

    def run_revision(self):
        from alembic.migration import MigrationContext
        from alembic.operations import Operations

        # SQLite supports the data operations and ADD COLUMN. These operations
        # need MySQL DDL, so record them without executing them on SQLite.
        with ExitStack() as stack:
            operations = {}
            for name in ("create_foreign_key", "create_unique_constraint", "alter_column",
                         "drop_constraint", "drop_column", "drop_index", "create_index"):
                operations[name] = stack.enter_context(patch(f"alembic.op.{name}"))
            stack.enter_context(Operations.context(MigrationContext.configure(self.connection)))
            self.revision.upgrade()
        return operations

    def test_matching_rows_keep_id_and_added_at(self):
        operations = self.run_revision()
        rows = self.connection.exec_driver_sql("SELECT id, blocked_ip_id, added_at FROM dangerous_ips").all()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][0:2], (3, 7))
        self.assertEqual(datetime.fromisoformat(str(rows[0][2])), datetime(2029, 1, 1, 12))
        self.assertTrue(operations["create_foreign_key"].called)

    def test_unmatched_rows_stop_before_destructive_ddl(self):
        self.connection.exec_driver_sql("INSERT INTO dangerous_ips (id, ip, added_at) VALUES (?, ?, ?)",
                                         (4, b"\xc0\x00\x02\x02", "2029-01-02 12:00:00"))
        self.connection.commit()
        with ExitStack() as stack:
            destructive = [stack.enter_context(patch(f"alembic.op.{name}"))
                           for name in ("drop_table", "drop_column", "drop_constraint", "drop_index")]
            from alembic.migration import MigrationContext
            from alembic.operations import Operations
            stack.enter_context(Operations.context(MigrationContext.configure(self.connection)))
            with self.assertRaisesRegex((RuntimeError, ValueError), r"(?i)match|missing|not found|without"):
                self.revision.upgrade()
            for operation in destructive:
                operation.assert_not_called()
        self.assertEqual(self.connection.exec_driver_sql("SELECT COUNT(*) FROM dangerous_ips").scalar_one(), 2)


if __name__ == "__main__":
    unittest.main()
