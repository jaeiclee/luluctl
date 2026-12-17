import io
import json
from pathlib import Path
import plistlib
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from test_cli import APP, CLI, ROOT, block, snapshot


class Boundaries(unittest.TestCase):
    def test_deny_without_echo_or_false_health(self):
        for outcome in (PermissionError(), subprocess.TimeoutExpired("log", 12),
                        subprocess.CompletedProcess([], 1, b"", b"SECRET"),
                        subprocess.CompletedProcess([], 0, b"", b"access denied")):
            with self.subTest(outcome=outcome):
                fake = {"side_effect": outcome} if isinstance(outcome, Exception) else {"return_value": outcome}
                with patch("subprocess.run", **fake) as call, patch("sys.argv", [CLI, "events", "recent"]), \
                        patch("sys.stdout", new_callable=io.StringIO) as out, \
                        patch("sys.stderr", new_callable=io.StringIO) as err, self.assertRaises(SystemExit) as exitcode:
                    runpy.run_path(CLI, run_name="__main__")
                self.assertEqual(exitcode.exception.code, 2)
                self.assertFalse(out.getvalue())
                self.assertIn(json.loads(err.getvalue())["issue"],
                              ("log_unavailable", "log_timeout", "log_denied_or_failed"))
                self.assertEqual(call.call_count, 1)
                self.assertEqual(call.call_args.args[0], [
                    "/usr/bin/log", "show", "--last", "900s", "--style", "ndjson",
                    "--predicate", 'subsystem == "com.objective-see.lulu"'])
                self.assertNotIn("shell", call.call_args.kwargs)

    def test_runtime_guard_and_terminal(self):
        # Fresh interpreter, audit actual zipapp including its imports and file opens.
        guard = '''
import os, sys, runpy, time, io, json
from datetime import datetime, timezone
cli, folder = sys.argv[1:]
bad = []
def audit(event, args):
    if (event.startswith(("subprocess.", "socket.", "os.exec", "os.spawn", "os.posix_spawn"))
        or event in ("os.kill", "os.killpg", "os.system")
        or (event=="open" and ("rules.plist" in str(args[0]) or "review.py" in str(args[0])))
        or (event=="import" and args[0]=="review")):
        bad.append(event)
        raise RuntimeError("forbidden")
sys.addaudithook(audit)
class Terminal(io.StringIO):
    def isatty(self):
        return True
row = json.loads(sys.stdin.readline())
class Fixture:
    buffer = None
    def read(self, size):
        row["timestamp"] = datetime.now(timezone.utc).isoformat()
        return (json.dumps(row)+'\\n{"finished":1,"count":1}\\n').encode()
sys.stdin = Fixture()
sys.stdin.buffer = sys.stdin
sys.stdout = Terminal()
sys.stderr = Terminal()
sys.argv = [cli,"events","tail","--fixture-stdin","--state",folder,"--bell"]
try:
    runpy.run_path(cli, run_name="__main__")
except SystemExit as result:
    assert result.code == 0
assert not bad and "review" not in sys.modules
assert "Widget" in sys.stdout.getvalue() and "PRIVATE" not in sys.stdout.getvalue()
assert sys.stderr.getvalue()=="\\a"
'''
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run([sys.executable, "-B", "-c", guard, CLI, directory],
                                    input=snapshot(block()), text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_rules_archive_read_only(self):
        sys.path.insert(0, str(ROOT / "src"))
        try:
            import review
            from common import Problem
        finally:
            sys.path.pop(0)
        u = plistlib.UID
        archive = {"$archiver": "NSKeyedArchiver", "$top": {"root": u(1)}, "$objects": [
            "$null", {"NS.keys": [u(2)], "NS.objects": [u(3)]}, "fake-key",
            {"NS.keys": [u(4)], "NS.objects": [u(5)]}, "rules",
            {"NS.objects": [u(6)]}, {"path": u(7), "action": u(8), "isDisabled": u(0)},
            APP, 0]}
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "archive"
            with self.assertRaises(Problem):
                review.load(path)
            original = plistlib.dumps(archive, fmt=plistlib.FMT_BINARY)
            path.write_bytes(original)
            item = next(iter(review.load(path).values()))[0]
            self.assertEqual((item["name"], item["action"], item["disabled"]), ("Widget", "block", False))
            self.assertEqual(path.read_bytes(), original)
            archive["$objects"][-1] = 2
            path.write_bytes(plistlib.dumps(archive, fmt=plistlib.FMT_BINARY))
            with self.assertRaises(Problem):
                review.load(path)
