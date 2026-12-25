import ipaddress
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch

from sqlalchemy.dialects import mysql

from threat_guard.collect import CollectionError, fetch_response, parse_response
from threat_guard.config import ConfigurationError, mysql_options
from threat_guard.database import create_database_engine, upsert_blocked_ips
from threat_guard.db_setup import apply_migrations
from threat_guard.models import Base


class StorageTests(unittest.TestCase):
    def test_upsert_updates_only_last_seen(self):
        connection = Mock()
        observed = datetime(2025, 1, 1)
        address = ipaddress.ip_address('192.0.2.1')
        upsert_blocked_ips(connection, [address], observed)
        statement = connection.execute.call_args.args[0]
        compiled = statement.compile(dialect=mysql.dialect())
        sql = str(compiled)
        update = sql.split('ON DUPLICATE KEY UPDATE')[1]
        self.assertIn('last_seen_at', update)
        self.assertNotIn('first_seen_at', update)
        self.assertNotIn('public_blacklist', update)
        self.assertIn(address.packed, compiled.params.values())
        self.assertIn(observed, compiled.params.values())

    def test_write_failure_propagates_to_transaction(self):
        connection = Mock()
        connection.execute.side_effect = RuntimeError('failed')
        with self.assertRaises(RuntimeError):
            upsert_blocked_ips(connection, [ipaddress.ip_address('2001:db8::1')])

    def test_models_contain_only_initial_tables(self):
        self.assertEqual(set(Base.metadata.tables), {'blocked_ips', 'dangerous_ips'})

    def test_migrations_use_existing_connection(self):
        engine = MagicMock()
        with patch('threat_guard.db_setup.command.upgrade') as upgrade:
            apply_migrations(engine)
        config, revision = upgrade.call_args.args
        self.assertEqual(revision, 'head')
        self.assertIs(config.attributes['connection'], engine.begin.return_value.__enter__.return_value)

    def test_migration_generates_mysql_sql_offline(self):
        result = subprocess.run([sys.executable, '-m', 'alembic', 'upgrade', 'head', '--sql'],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('CREATE TABLE blocked_ips', result.stdout)
        self.assertIn('CREATE TABLE dangerous_ips', result.stdout)

    def test_tls_is_required(self):
        with tempfile.TemporaryDirectory() as directory:
            ca = Path(directory) / 'ca.pem'
            ca.write_text('test placeholder')
            values = dict(DB_HOST='example.invalid', DB_PORT='3306', DB_USER='test',
                          DE_PASS='test', DB_NAME='test', DB_SSL_CA=str(ca))
            options = mysql_options(values)
            self.assertTrue(options['ssl_verify_cert'])
            self.assertTrue(options['ssl_verify_identity'])
            with patch('threat_guard.database.create_engine') as create_engine:
                create_database_engine(values)
            self.assertTrue(create_engine.call_args.kwargs['connect_args']['ssl_verify_identity'])
            del values['DB_SSL_CA']
            with self.assertRaises(ConfigurationError):
                mysql_options(values)


class CollectionTests(unittest.TestCase):
    @patch('threat_guard.collect.subprocess.run')
    def test_invalid_ssh_settings_do_not_start_a_process(self, run):
        values = {'SSH_HOST': 'example.invalid', 'SSH_USER': 'collector',
                  'SSH_REMOTE_COMMAND': 'collect', 'SSH_KEY_PATH': '/test/key'}
        for setting, value in [('SSH_HOST', '-oProxyCommand=invalid'),
                               ('SSH_USER', 'user@other'),
                               ('SSH_REMOTE_COMMAND', 'collect\nother')]:
            with self.subTest(setting=setting), self.assertRaises(ConfigurationError):
                fetch_response({**values, setting: value})
        run.assert_not_called()

    @patch('threat_guard.collect.subprocess.run')
    @patch('threat_guard.collect.Path.is_file', return_value=True)
    def test_ssh_failure_is_not_an_empty_result(self, is_file, run):
        run.return_value.returncode = 255
        with self.assertRaises(CollectionError):
            fetch_response({'SSH_HOST': 'example.invalid', 'SSH_USER': 'test-user',
                            'SSH_REMOTE_COMMAND': 'collect', 'SSH_KEY_PATH': '/test/key'})
        self.assertEqual(run.call_args.kwargs['timeout'], 30)

    def test_filtered_header_used_is_total_table_size_not_result_count(self):
        response = '# table: public-https, type: ipv6, size:102400, used:5\n'
        self.assertEqual(parse_response(response), [])


if __name__ == '__main__':
    unittest.main()
