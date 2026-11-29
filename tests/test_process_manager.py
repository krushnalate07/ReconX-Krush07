import os
import signal
import subprocess
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch, MagicMock

from lab import process_manager as pm


class TestProcessManager(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

        self.pid_dir = self.root / "pids"
        self.log_dir = self.root / "logs"

        self.pid_dir.mkdir(mode=0o700)
        self.log_dir.mkdir(mode=0o700)

        self.patches = [
            patch.object(pm, "PID_DIR", self.pid_dir),
            patch.object(pm, "LOG_DIR", self.log_dir),
            patch.object(pm, "STARTED", []),
        ]

        for item in self.patches:
            item.start()
            self.addCleanup(item.stop)

        self.addCleanup(self.temp.cleanup)
        self.addCleanup(self.cleanup_processes)

    def cleanup_processes(self):
        for entry in pm.STARTED:
            process = entry["process"]
            fd = entry["fd"]

            try:
                if isinstance(process, subprocess.Popen):
                    if process.poll() is None:
                        process.terminate()

                        try:
                            process.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait(timeout=5)
            finally:
                if isinstance(process, subprocess.Popen):
                    if fd is not None:
                        os.close(fd)

        pm.STARTED.clear()

    def test_process_start_time(self):
        result = pm.start_time(os.getpid())
        self.assertTrue(result.isdigit())

    def test_invalid_pid(self):
        with self.assertRaises(OSError):
            pm.start_time(-1)

    def test_valid_file(self):
        path = self.root / "valid.txt"
        path.write_text("ReconX")
        pm.validate_file(path)

    def test_symbolic_link_rejected(self):
        target = self.root / "target.txt"
        target.write_text("ReconX")

        link = self.root / "link.txt"
        link.symlink_to(target)

        with self.assertRaises(RuntimeError):
            pm.validate_file(link)

    def test_hard_link_rejected(self):
        target = self.root / "target.txt"
        target.write_text("ReconX")

        link = self.root / "hardlink.txt"
        os.link(target, link)

        with self.assertRaises(RuntimeError):
            pm.validate_file(target)

    def test_directory_as_file_rejected(self):
        with self.assertRaises(RuntimeError):
            pm.validate_file(self.root)

    def test_pidfd_exit_detection(self):
        fd = os.pidfd_open(os.getpid())

        try:
            self.assertFalse(pm.exited(fd))
        finally:
            os.close(fd)

    def test_append_logging(self):
        log = self.log_dir / "test.log"
        original = b"Original log content\n"

        log.write_bytes(original)

        pm.start_server(
            "test",
            ["-c", "print('New log content')"]
        )

        process = pm.STARTED[0]["process"]
        process.wait(timeout=5)

        content = log.read_bytes()

        self.assertTrue(content.startswith(original))
        self.assertIn(b"ReconX startup:", content)
        self.assertIn(b"New log content", content)

        pm.rollback()

    def test_successful_rollback(self):
        pm.start_server(
            "test",
            ["-c", "import time; time.sleep(30)"]
        )

        entry = pm.STARTED[0]
        record = entry["record"]

        self.assertTrue(record.exists())

        pm.rollback()

        self.assertIsNotNone(entry["process"].poll())
        self.assertFalse(record.exists())

        self.assertTrue(
            (self.log_dir / "test.log").exists()
        )

    def test_pid_record_mismatch_preserved(self):
        pm.start_server(
            "test",
            ["-c", "import time; time.sleep(30)"]
        )

        entry = pm.STARTED[0]
        record = entry["record"]

        record.write_text("999999 123456\n")

        pm.rollback()

        self.assertIsNotNone(entry["process"].poll())
        self.assertTrue(record.exists())

        self.assertEqual(
            record.read_text(),
            "999999 123456\n"
        )

    def test_termination_timeout_preserves_record(self):
        process = MagicMock()
        process.pid = 12345

        record = self.pid_dir / "test.pid"
        record.write_text("12345 67890\n")

        pm.STARTED.append({
            "name": "test",
            "process": process,
            "fd": 99,
            "record": record,
            "identity": "67890",
        })

        with patch.object(
            pm, "exited", return_value=False
        ), patch.object(
            pm.signal, "pidfd_send_signal"
        ) as mock_signal:

            pm.rollback()

            mock_signal.assert_called_once_with(
                99, signal.SIGTERM
            )

        self.assertTrue(record.exists())

        process.wait.assert_not_called()

    def test_health_check_failure(self):
        result = MagicMock()
        result.returncode = 1
        result.stdout = ""

        with patch.object(
            pm.subprocess,
            "run",
            return_value=result
        ) as mock_run, patch.object(
            pm.time, "sleep"
        ):

            with self.assertRaises(RuntimeError):
                pm.health_check(
                    "Test",
                    ["mock-command"]
                )

        self.assertEqual(mock_run.call_count, 10)


if __name__ == "__main__":
    unittest.main()
