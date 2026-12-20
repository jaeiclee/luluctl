import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from test_cli import CLI, ROOT

sys.path.insert(0, CLI)
import events, desktop, monitor, spool
from common import Problem
sys.path.pop(0)


class Monitor(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.count = self.folder / "monitor.starts"
        self.count.write_text("1")
        self.sleep = self.enterContext(patch("monitor.time.sleep"))
        self.submit = self.enterContext(patch("desktop.submit", return_value="native"))
        self.enterContext(patch("monitor.emit"))

    def test_retries_reset_after_each_completed_scan(self):
        health = monitor.Health(self.folder)
        fallback = Mock()
        calls = 0
        def scan():
            nonlocal calls
            calls += 1
            if calls in (3, 6):
                health.success()
            if calls == 8:
                return 0
            raise Problem("log_timeout")
        self.assertEqual(health.run(scan, fallback), 0)
        self.assertEqual([c.args[0] for c in self.sleep.call_args_list], [2, 5, 2, 5, 15, 2, 5])
        self.assertEqual(fallback.call_count, 7)
        self.submit.assert_not_called()

    def test_repeated_timeout_is_bounded_and_no_raw_diagnostics(self):
        health = monitor.Health(self.folder)
        with self.assertRaisesRegex(Problem, "log_timeout"):
            health.run(Mock(side_effect=Problem("log_timeout")), Mock())
        self.assertEqual([x.args[0] for x in self.sleep.call_args_list], [2, 5, 15, 30])
        self.assertEqual(monitor.status(self.folder)["history"][-1]["code"], "log_timeout")
        self.assertEqual(self.count.read_text(), "1")
        with self.assertRaises(RuntimeError):
            health.run(Mock(side_effect=RuntimeError("PRIVATE_TOKEN")), Mock())
        self.assertNotIn("PRIVATE_TOKEN", (self.folder/"monitor.health").read_text())
        self.assertEqual(monitor.status(self.folder)["history"][-1]["code"], "unexpected_failure")
        self.submit.assert_not_called()

    def test_reset_requires_sustained_progress_and_no_sleep_gap(self):
        self.count.write_text("4")
        health = monitor.Health(self.folder)
        with patch("monitor.time.monotonic", return_value=1):
            health.success()
        with patch("monitor.time.monotonic", return_value=1000) as clock:
            for tick in range(1000, 1600, 5):
                clock.return_value = tick
                health.success()
            self.assertEqual(monitor.status(self.folder)["restarts"], 3)
            clock.return_value = 1600
            health.success()
        self.assertEqual(self.count.read_text(), "1")
        self.count.write_text("2")
        monitor.Health(self.folder)
        self.assertEqual(monitor.status(self.folder)["history"][-2]["code"], "process_interrupted")
        self.count.write_text("5")
        self.assertTrue(monitor.status(self.folder)["stopped"])

    def test_history_cli_preserves_old_rows_and_is_read_only(self):
        state = self.folder / "Library/Application Support/luluctl"
        state.mkdir(parents=True, mode=0o700)
        path = state / "monitor.health"
        monitor.atomic(path, json.dumps([[1700000000, "running", 0]]))
        monitor.atomic(state / "monitor.starts", "2")
        health = monitor.Health(state)
        health.phase = "read"
        health.record("log_timeout", 5)
        health.phase = "commit"
        health.success()
        before = {p.name: p.read_bytes() for p in state.iterdir()}
        out = subprocess.check_output([CLI, "monitor", "--history"], text=True,
                                      env=dict(os.environ, HOME=str(self.folder)), timeout=5)
        self.assertIn("legacy  running", out)
        self.assertIn("process_interrupted", out)
        self.assertIn("read  log_timeout · 5초 후 재시도 · 재시작 1/3", out)
        self.assertIn("commit  running", out)
        self.assertEqual(before, {p.name: p.read_bytes() for p in state.iterdir()})
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_history_rejects_untrusted_or_missing_data_without_launching(self):
        state = self.folder / "Library/Application Support/luluctl"
        state.mkdir(parents=True, mode=0o700)
        path = state / "monitor.health"
        for issue in ("missing_monitor_history", "history_invalid", "history_invalid"):
            result = subprocess.run([CLI, "monitor", "--history"], text=True, capture_output=True,
                                    env=dict(os.environ, HOME=str(self.folder)), timeout=5)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(json.loads(result.stderr)["issue"], issue)
            self.assertNotIn("PRIVATE", result.stdout + result.stderr)
            if path.exists():
                path.unlink()
                path.symlink_to(self.count)
            else:
                monitor.atomic(path, json.dumps([[1, "running", 0, "PRIVATE", 0]]))
        self.assertFalse((state / "monitor.starts").exists())

    def test_history_retention_and_explicit_reset_preserve_last_stop(self):
        health = monitor.Health(self.folder)
        health.rows = [[t, "running", 0, "commit", 0] for t in range(256)]
        health.record("log_timeout", 2)
        self.assertEqual(len(monitor.history(self.folder)), 256)
        self.assertEqual(monitor.history(self.folder)[0][0], 1)
        self.assertEqual(len(monitor.status(self.folder)["history"]), 12)
        self.count.write_text("5")
        expected = monitor.status(self.folder)["history"][-1]
        self.assertEqual(expected["code"], "restart_limit")
        monitor.reset_guard(self.folder)
        self.assertFalse(self.count.exists())
        monitor.Health(self.folder)
        self.assertEqual(monitor.status(self.folder)["history"][-2], expected)

    def test_fallback_failure_records_cause_once_without_payload(self):
        health = monitor.Health(self.folder)
        health.phase = "read"
        failure = OSError("PRIVATE")
        with self.assertRaises(OSError):
            health.run(Mock(side_effect=Problem("log_timeout")), Mock(side_effect=failure))
        health.failed(failure)
        rows = monitor.status(self.folder)["history"]
        self.assertEqual([(r["code"],r["phase"]) for r in rows],
                         [("starting","startup"),("log_timeout","read"),("io_error","fallback")])
        self.assertNotIn("PRIVATE", (self.folder/"monitor.health").read_text())

    def test_managed_entrypoint_records_startup_failure_before_database_open(self):
        state = self.folder / "Library/Application Support/luluctl"
        state.mkdir(parents=True, mode=0o700)
        monitor.atomic(state / "monitor.starts", "1")
        with patch.object(sys, "argv", [CLI, "monitor", "--managed"]), \
                patch.dict(os.environ, HOME=str(self.folder)), patch("recovery.installed"), \
                patch("spool.connect", side_effect=Problem("unsafe_state")), \
                patch("common.emit"), self.assertRaises(SystemExit) as status:
            runpy.run_path(CLI, run_name="__main__")
        self.assertEqual(status.exception.code, 2)
        self.assertEqual([(r[1], r[3]) for r in monitor.history(state)],
                         [("starting", "startup"), ("unsafe_state", "startup")])
        self.submit.assert_not_called()

    def test_history_write_failure_does_not_restart_monitor(self):
        health = monitor.Health(self.folder)
        with patch("monitor.atomic", side_effect=OSError("PRIVATE")):
            health.success()
        health.record("running")
        self.assertEqual(monitor.history(self.folder)[-2][1], "history_write_failed")
        self.assertEqual(self.count.read_text(), "1")

    def test_cli_timeout_drains_pending_without_advancing_cursor(self):
        now = time.time()
        with spool.connect(self.folder, "desktop", "unified-log") as db:
            db.execute("INSERT INTO incidents(id,app,first,last,total) VALUES('abc','fake',?,?,1)",(now,now))
            before = db.execute("SELECT cursor FROM config").fetchone()[0]
        def read(*args):
            if not self.submit.called:
                raise Problem("log_timeout")
            with spool.connect(self.folder,"desktop") as db:
                self.assertEqual(db.execute("SELECT cursor FROM config").fetchone()[0],before)
            return []
        with patch.object(sys,"argv",[CLI,"events","tail","--notify","--cycles","1","--state",str(self.folder)]), \
                patch.object(events,"read",side_effect=read), self.assertRaises(SystemExit) as status:
            runpy.run_path(CLI,run_name="__main__")
        self.assertEqual(status.exception.code,0)
        self.submit.assert_called_once_with("abc","App fake")

    @unittest.skipUnless(sys.platform == "darwin" and shutil.which("swiftc"), "macOS Swift compiler")
    def test_native_limit_survives_separate_processes(self):
        driver = self.folder/"main.swift"
        binary = self.folder/"check"
        driver.write_text('''import Foundation
let state = URL(fileURLWithPath: CommandLine.arguments[1])
do { print(try claimMonitorStart(in: state)) } catch { print("unsafe") }
''')
        subprocess.run(["swiftc", ROOT/"macos/Monitor.swift", driver, "-o", binary], check=True)
        def start():
            return subprocess.check_output([binary,self.folder], text=True).strip()
        new = self.folder/"new"
        self.assertEqual(subprocess.check_output([binary,new],text=True).strip(), "run")
        self.assertEqual(new.stat().st_mode & 0o777, 0o700)
        self.count.unlink()
        self.assertEqual([start() for _ in range(7)], ["run"]*4+["notify","stopped","stopped"])
        self.assertTrue(monitor.status(self.folder)["stopped"])
        self.count.write_text("x")
        self.assertEqual(start(), "unsafe")
        self.count.unlink()
        self.count.symlink_to(driver)
        self.assertEqual(start(), "unsafe")
