import io
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from test_cli import CLI, block, snapshot


class Notifications(unittest.TestCase):
    def test_notifications_are_opt_in_and_live_only(self):
        for flag in ("--fixture-stdin", "--consumer=external"):
            result = subprocess.run([CLI, "events", "tail", "--state", "unused", "--notify", flag],
                                    input="", text=True, capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(json.loads(result.stderr)["issue"], "desktop_requires_local_live_source")

    def test_local_consumer(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixed = []
            row = None

            def process(command, **kwargs):
                nonlocal row
                if command[0] == "/usr/bin/log":
                    if row is None:
                        row = block()
                    return subprocess.CompletedProcess(command, 0, snapshot(row).encode(), b"")
                self.assertEqual(command[0], "/usr/bin/osascript")
                self.assertEqual(command[-1], "Widget")
                self.assertNotIn("Widget", command[2])
                fixed.append(command)
                return subprocess.CompletedProcess(command, 0, "submitted\n", "")

            with patch("sys.argv", [CLI, "events", "tail", "--state", tmp, "--notify",
                                    "--names", "--cycles", "2"]), patch("time.sleep"), \
                    patch("subprocess.run", side_effect=process), patch("sys.stdout", io.StringIO()), \
                    self.assertRaises(SystemExit) as exc:
                runpy.run_path(CLI, run_name="__main__")
            self.assertEqual(exc.exception.code, 0)
            self.assertEqual(len(fixed), 1)
            status = subprocess.check_output([CLI, "events", "status", "--consumer", "desktop",
                                              "--state", tmp])
            self.assertEqual(json.loads(status)["counts"], {"script": 1})

    def test_native_receipt_and_no_double_post(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "MacOS/luluctl"
            binary.parent.mkdir()
            binary.touch()
            sys.path.insert(0, CLI)
            try:
                import desktop
            finally:
                sys.path.pop(0)
            for response, expected in [("submitted", "native"), ("unconfirmed", None)]:
                reply = subprocess.CompletedProcess([], int(expected is None), response, "")
                with patch("sys.argv", [str(Path(tmp) / "Resources/cli.pyz")]), \
                        patch("subprocess.run", return_value=reply) as call:
                    self.assertEqual(desktop.submit("a" * 32, "Widget"), expected)
                    self.assertEqual(call.call_count, 1)
                    self.assertEqual(call.call_args.args[0], [str(binary), "_post"])
