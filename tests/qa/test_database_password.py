"""Offline MySQL configuration check.

Run with python -m unittest discover -s tests/qa -p test_database_password.py.
DB_PASS alone must supply the password without a connection or an .env file.
"""

from pathlib import Path
import tempfile
import unittest

from threat_guard.config import mysql_options


class DatabasePasswordTests(unittest.TestCase):
    def test_db_pass_without_legacy_password(self):
        with tempfile.TemporaryDirectory() as directory:
            ca = Path(directory) / "test-ca.pem"
            ca.write_text("dummy CA fixture", encoding="utf-8")
            values = {
                "DB_HOST": "mysql.example.invalid",
                "DB_PORT": "3306",
                "DB_NAME": "test_database",
                "DB_USER": "test_user",
                "DB_PASS": "dummy-password",
                "DB_SSL_CA": str(ca),
            }
            options = mysql_options(values)
            self.assertEqual(options["password"], values["DB_PASS"])
            self.assertTrue(options["ssl_verify_cert"])
            self.assertTrue(options["ssl_verify_identity"])


if __name__ == "__main__":
    unittest.main()
