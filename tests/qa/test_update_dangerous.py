"""Offline promotion and foreign-key checks with an in-memory database."""

from datetime import datetime, timedelta
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
HAS_DEPS = all(importlib.util.find_spec(name) for name in ("sqlalchemy", "alembic"))


@unittest.skipUnless(HAS_DEPS, "SQLAlchemy and Alembic are required")
class PromotionTests(unittest.TestCase):
    def setUp(self):
        import sqlalchemy as sa

        self.engine = sa.create_engine("sqlite:///:memory:")
        self.addCleanup(self.engine.dispose)
        metadata = sa.MetaData()
        self.blocked = sa.Table("blocked_ips", metadata,
            sa.Column("id", sa.Integer, primary_key=True),
            sa.Column("ip", sa.LargeBinary, nullable=False, unique=True),
            sa.Column("first_seen_at", sa.DateTime, nullable=False),
            sa.Column("last_seen_at", sa.DateTime, nullable=False),
            sa.Column("abuseipdb_score", sa.Integer),
            sa.Column("abuseipdb_checked_at", sa.DateTime))
        self.dangerous = sa.Table("dangerous_ips", metadata,
            sa.Column("id", sa.Integer, primary_key=True),
            sa.Column("blocked_ip_id", sa.Integer, sa.ForeignKey("blocked_ips.id"), unique=True, nullable=False),
            sa.Column("added_at", sa.DateTime, nullable=False))
        with self.engine.connect() as connection:
            connection.exec_driver_sql("PRAGMA foreign_keys=ON")
            metadata.create_all(connection)
            connection.commit()
        self.now = datetime(2030, 1, 10, 12)

    def test_threshold_duplicates_and_added_at(self):
        import sqlalchemy as sa
        from threat_guard.update_dangerous import promote_dangerous

        old = self.now - timedelta(days=2)
        with self.engine.begin() as connection:
            connection.execute(self.blocked.insert(), [
                {"id": i, "ip": bytes([192, 0, 2, i]), "first_seen_at": old,
                 "last_seen_at": old, "abuseipdb_score": score}
                for i, score in enumerate((None, 79, 80, 81, 100), start=1)
            ])
            promote_dangerous(connection, self.now)
            rows = connection.execute(sa.select(self.dangerous.c.blocked_ip_id,
                                                self.dangerous.c.added_at)).all()
            self.assertCountEqual(rows, [(4, self.now), (5, self.now)])
            promote_dangerous(connection, self.now + timedelta(hours=1))
            rows = connection.execute(sa.select(self.dangerous.c.blocked_ip_id,
                                                self.dangerous.c.added_at)).all()
            self.assertCountEqual(rows, [(4, self.now), (5, self.now)])
            newer = self.now + timedelta(days=1)
            connection.execute(self.blocked.update().where(self.blocked.c.id == 4).values(last_seen_at=newer))
            connection.execute(self.blocked.update().where(self.blocked.c.id == 5).values(abuseipdb_score=0))
            promote_dangerous(connection, newer + timedelta(hours=1))
            rows = connection.execute(sa.select(self.dangerous.c.blocked_ip_id,
                                                self.dangerous.c.added_at)).all()
            self.assertCountEqual(rows, [(4, newer), (5, self.now)])

    def test_model_has_unique_foreign_key(self):
        from sqlalchemy import UniqueConstraint
        from threat_guard.models import DangerousIp

        table = DangerousIp.__table__
        column = table.c.blocked_ip_id
        self.assertFalse(column.nullable)
        self.assertEqual({key.target_fullname for key in column.foreign_keys}, {"blocked_ips.id"})
        unique = column.unique or any(
            isinstance(constraint, UniqueConstraint) and list(constraint.columns.keys()) == ["blocked_ip_id"]
            for constraint in table.constraints) or any(
            index.unique and list(index.columns.keys()) == ["blocked_ip_id"] for index in table.indexes)
        self.assertTrue(unique)

    def test_existing_entries_refresh_after_score_falls_or_becomes_null(self):
        import sqlalchemy as sa
        from threat_guard.update_dangerous import promote_dangerous

        old = self.now - timedelta(days=2)
        latest = self.now + timedelta(days=1)
        with self.engine.begin() as connection:
            connection.execute(self.blocked.insert(), [
                {"id": i, "ip": bytes([192, 0, 2, i]), "first_seen_at": old,
                 "last_seen_at": latest, "abuseipdb_score": score}
                for i, score in enumerate((79, None, 79, 80), start=1)
            ])
            connection.execute(self.dangerous.insert(), [
                {"blocked_ip_id": 1, "added_at": self.now},
                {"blocked_ip_id": 2, "added_at": self.now},
            ])
            promote_dangerous(connection, latest + timedelta(hours=1))
            rows = connection.execute(sa.select(self.dangerous.c.blocked_ip_id,
                                                self.dangerous.c.added_at)).all()
            self.assertCountEqual(rows, [(1, latest), (2, latest)])
            connection.execute(self.blocked.update().values(last_seen_at=old))
            promote_dangerous(connection, latest + timedelta(hours=2))
            rows = connection.execute(sa.select(self.dangerous.c.blocked_ip_id,
                                                self.dangerous.c.added_at)).all()
            self.assertCountEqual(rows, [(1, latest), (2, latest)])

    def test_update_removes_low_and_null_scores_before_promotion(self):
        import sqlalchemy as sa
        from threat_guard.update_dangerous import update_dangerous

        previous = self.now - timedelta(days=2)
        seen = self.now - timedelta(hours=1)
        scores = (79, 80, None, 81, 100, 79, 80, None)
        with self.engine.begin() as connection:
            connection.execute(self.blocked.insert(), [
                {"id": i, "ip": bytes([192, 0, 2, i]), "first_seen_at": previous,
                 "last_seen_at": seen, "abuseipdb_score": score}
                for i, score in enumerate(scores, start=1)
            ])
            connection.execute(self.dangerous.insert(), [
                {"blocked_ip_id": i, "added_at": previous} for i in (1, 2, 3, 4)
            ])
            history = connection.execute(sa.select(self.blocked).order_by(self.blocked.c.id)).all()

        # The caller can roll back both cleanup and promotion together.
        with self.engine.connect() as connection:
            transaction = connection.begin()
            update_dangerous(connection, self.now)
            transaction.rollback()
            rows = connection.execute(sa.select(self.dangerous.c.blocked_ip_id,
                                                self.dangerous.c.added_at)).all()
            self.assertCountEqual(rows, [(i, previous) for i in (1, 2, 3, 4)])

        with self.engine.begin() as connection:
            update_dangerous(connection, self.now)
            rows = connection.execute(sa.select(self.dangerous.c.blocked_ip_id,
                                                self.dangerous.c.added_at)).all()
            self.assertCountEqual(rows, [(2, seen), (4, seen), (5, self.now)])
            self.assertEqual(connection.execute(sa.select(self.blocked).order_by(self.blocked.c.id)).all(), history)


if __name__ == "__main__":
    unittest.main()
