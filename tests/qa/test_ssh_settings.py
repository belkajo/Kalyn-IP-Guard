"""Offline checks for configurable SSH settings."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


class SshSettingsTests(unittest.TestCase):
    def setUp(self):
        from threat_guard import collect

        self.collect = collect
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.key = Path(self.directory.name) / "test-key"
        self.key.write_text("fixture only", encoding="utf-8")

    def run_fetch(self, values):
        with patch.object(self.collect.subprocess, "run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = "fixture response"
            self.assertEqual(self.collect.fetch_response(values), "fixture response")
        return run.call_args.args[0]

    def test_configurable_destination_command_and_key(self):
        command = self.run_fetch({"SSH_HOST": "example.invalid", "SSH_USER": "test-user",
                                  "SSH_REMOTE_COMMAND": "sudo -n /example/collect",
                                  "SSH_KEY_PATH": str(self.key)})
        self.assertEqual(command[0], "ssh")
        self.assertEqual(command[command.index("-i") + 1], str(self.key.resolve()))
        self.assertEqual(command[-2:], ["test-user@example.invalid", "sudo -n /example/collect"])
        self.assertIn("StrictHostKeyChecking=yes", command)

    def test_missing_key_is_rejected_without_ssh(self):
        values = {"SSH_HOST": "example.invalid", "SSH_USER": "test-user",
                  "SSH_REMOTE_COMMAND": "sudo -n /example/collect"}
        with patch.object(self.collect.subprocess, "run") as run:
            with self.assertRaises(self.collect.ConfigurationError):
                self.collect.fetch_response(values)
            run.assert_not_called()

    def test_nonexistent_key_is_rejected_without_ssh(self):
        values = {"SSH_HOST": "example.invalid", "SSH_USER": "test-user",
                  "SSH_REMOTE_COMMAND": "sudo -n /example/collect",
                  "SSH_KEY_PATH": str(self.key.parent / "missing")}
        with patch.object(self.collect.subprocess, "run") as run:
            with self.assertRaises(self.collect.ConfigurationError):
                self.collect.fetch_response(values)
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
