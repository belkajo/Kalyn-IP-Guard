"""Offline black-box tests for the initial MySQL migration."""

import importlib.util
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
HAS_DEPENDENCIES = all(importlib.util.find_spec(name) for name in ("alembic", "sqlalchemy", "pymysql"))


@unittest.skipUnless(HAS_DEPENDENCIES, "Alembic, SQLAlchemy and PyMySQL are required")
class MigrationCliTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        # Copy only code and migration configuration. Never copy .env or keys.
        shutil.copy2(ROOT / "alembic.ini", self.root / "alembic.ini")
        for name in ("threat_guard", "alembic", "migrations"):
            source = ROOT / name
            if source.is_dir():
                shutil.copytree(source, self.root / name, ignore=shutil.ignore_patterns(
                    "__pycache__", "*.pyc", ".env*", "*.pem", "*.key", ".git"))
        # Fail closed if an offline command accidentally tries a Python socket.
        (self.root / "sitecustomize.py").write_text(
            "import socket\n"
            "def blocked(*args, **kwargs):\n"
            "    raise OSError('Network access forbidden in offline QA')\n"
            "class OfflineSocket(socket.socket):\n"
            "    connect = blocked\n"
            "    connect_ex = blocked\n"
            "socket.socket = OfflineSocket\n"
            "socket.create_connection = blocked\n", encoding="utf-8")
        self.env = {"PATH": os.defpath, "HOME": str(self.root), "PYTHONPATH": str(self.root)}

    def run_module(self, module, *args):
        return subprocess.run([sys.executable, "-m", module, *args], cwd=self.root,
                              env=self.env, capture_output=True, text=True, timeout=30)

    def test_renders_initial_mysql_schema_without_credentials(self):
        result = self.run_module("alembic", "upgrade", "0001_initial_lists", "--sql")
        self.assertEqual(result.returncode, 0, result.stderr)
        sql = result.stdout
        for table in ("blocked_ips", "dangerous_ips"):
            statement = re.search(
                rf"CREATE\s+TABLE\s+`?{table}`?\s*\((.*?);", sql, re.I | re.S)
            self.assertIsNotNone(statement, f"Missing CREATE TABLE for {table}")
            self.assertRegex(statement.group(1), r"(?i)\bip`?\s+VARBINARY\(16\)")
            inline_unique = re.search(r"(?i)UNIQUE\s*\(\s*`?ip`?\s*\)", statement.group(1))
            indexed_unique = re.search(
                rf"(?i)CREATE\s+UNIQUE\s+INDEX\s+\S+\s+ON\s+`?{table}`?\s*\(\s*`?ip`?\s*\)", sql)
            self.assertTrue(inline_unique or indexed_unique, f"Missing unique IP constraint on {table}")
        self.assertRegex(sql, r"(?i)CREATE\s+TABLE\s+`?alembic_version`?")
        self.assertRegex(sql, r"(?i)INSERT\s+INTO\s+`?alembic_version`?\s*\(")

    def test_setup_requires_explicit_apply(self):
        help_result = self.run_module("threat_guard.db_setup", "--help")
        self.assertEqual(help_result.returncode, 0, help_result.stderr)
        self.assertIn("--apply", help_result.stdout)
        result = self.run_module("threat_guard.db_setup")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("--apply", result.stderr)

    def test_reputation_revision_preserves_existing_tables(self):
        result = self.run_module("alembic", "upgrade", "0002_abuseipdb", "--sql")
        self.assertEqual(result.returncode, 0, result.stderr)
        sql = result.stdout
        for column in ("abuseipdb_score", "abuseipdb_checked_at"):
            with self.subTest(column=column):
                self.assertRegex(sql, rf"(?i)ALTER\s+TABLE\s+`?blocked_ips`?\s+ADD\s+COLUMN\s+`?{column}`?\b")
        for column in ("public_blacklist_listed", "public_blacklist_checked_at"):
            self.assertRegex(sql, rf"(?i)\b{column}\b")
        self.assertNotRegex(sql, r"(?i)\bDROP\s+(?:TABLE|COLUMN)\b")

    def test_public_blacklist_removal_only_drops_its_columns(self):
        result = self.run_module("alembic", "upgrade", "0002_abuseipdb:0003_remove_public_blacklist", "--sql")
        self.assertEqual(result.returncode, 0, result.stderr)
        sql = result.stdout
        drops = re.findall(
            r"(?i)ALTER\s+TABLE\s+`?blocked_ips`?\s+DROP\s+COLUMN\s+`?(\w+)`?", sql)
        self.assertCountEqual(drops, ["public_blacklist_listed", "public_blacklist_checked_at"])
        self.assertEqual(len(re.findall(r"(?i)\bDROP\s+COLUMN\b", sql)), 2)
        self.assertNotRegex(sql, r"(?i)\b(?:DROP\s+TABLE|ADD\s+COLUMN|MODIFY\s+COLUMN|CHANGE\s+COLUMN|RENAME\s+TABLE)\b")
        self.assertNotRegex(sql, r"(?i)\babuseipdb_(?:score|checked_at)\b")

    def test_current_model_excludes_public_blacklist_columns(self):
        from threat_guard.models import BlockedIp

        columns = set(BlockedIp.__table__.columns.keys())
        self.assertTrue({"abuseipdb_score", "abuseipdb_checked_at"} <= columns)
        self.assertFalse({"public_blacklist_listed", "public_blacklist_checked_at"} & columns)


if __name__ == "__main__":
    unittest.main()
