"""Exercise collector lock lifecycle in isolated temporary home directories."""

import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
WORKER = '''
import sys
from threat_guard.collect import CollectionError, collection_lock

try:
    with collection_lock():
        print("READY", flush=True)
        if sys.argv[1] == "hold":
            sys.stdin.readline()
        elif sys.argv[1] == "raise":
            raise ValueError("test failure")
except CollectionError:
    sys.exit(23)
except ValueError:
    sys.exit(24)
'''


class LockLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.TemporaryDirectory()
        self.addCleanup(self.home.cleanup)
        self.lock = Path(self.home.name) / ".local/state/kalyn-threat-guard/collect.lock"
        self.env = {"HOME": self.home.name, "PATH": os.defpath, "PYTHONPATH": str(ROOT),
                    "PYTHONDONTWRITEBYTECODE": "1"}

    def command(self, mode):
        return [sys.executable, "-c", WORKER, mode]

    def run_worker(self, mode):
        return subprocess.run(self.command(mode), cwd=ROOT, env=self.env,
                              capture_output=True, text=True, timeout=10)

    def hold_lock(self):
        process = subprocess.Popen(self.command("hold"), cwd=ROOT, env=self.env,
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True)
        self.addCleanup(self.stop_worker, process)
        ready, _, _ = select.select([process.stdout], [], [], 10)
        self.assertTrue(ready, "Worker did not report readiness")
        line = process.stdout.readline()
        self.assertEqual(line.strip(), "READY", "Worker failed to acquire lock")
        self.assertTrue(self.lock.is_file(), "Lock file must exist while held")
        return process

    @staticmethod
    def stop_worker(process):
        if process.poll() is None:
            process.kill()
        process.communicate(timeout=10)

    def assert_can_acquire(self):
        result = self.run_worker("once")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("READY", result.stdout)
        self.assertFalse(self.lock.exists(), "Lock file must be removed on exit")

    def test_normal_exit_and_exception_remove_file(self):
        self.assert_can_acquire()
        result = self.run_worker("raise")
        self.assertEqual(result.returncode, 24, result.stderr)
        self.assertIn("READY", result.stdout)
        self.assertFalse(self.lock.exists())

    def test_second_process_is_rejected_without_disturbing_holder(self):
        holder = self.hold_lock()
        result = self.run_worker("once")
        self.assertEqual(result.returncode, 23, result.stderr)
        self.assertIsNone(holder.poll())
        self.assertTrue(self.lock.exists())
        holder.communicate("\n", timeout=10)
        self.assertEqual(holder.returncode, 0)
        self.assertFalse(self.lock.exists())

    def test_stale_file_without_holder_is_recovered(self):
        self.lock.parent.mkdir(parents=True, exist_ok=True)
        self.lock.write_text("stale", encoding="utf-8")
        self.assert_can_acquire()

    def test_sigterm_cleans_up(self):
        holder = self.hold_lock()
        holder.send_signal(signal.SIGTERM)
        holder.communicate(timeout=10)
        self.assertIsNotNone(holder.returncode)
        self.assertFalse(self.lock.exists(), "SIGTERM must remove the lock file")
        self.assert_can_acquire()

    def test_sigkill_recovers_on_next_run(self):
        holder = self.hold_lock()
        holder.kill()
        holder.communicate(timeout=10)
        self.assertEqual(holder.returncode, -signal.SIGKILL)
        # SIGKILL cannot run cleanup; the next process must recover the stale file.
        self.assert_can_acquire()


if __name__ == "__main__":
    unittest.main()
