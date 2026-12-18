import io
import json
from pathlib import Path
import plistlib
import runpy
import subprocess
import sys
import tempfile
import time
import unicodedata
import unittest
from unittest.mock import patch

from test_cli import CLI, block, snapshot
sys.path.insert(0, CLI)
import display, events, review, desktop
from common import digest, label
sys.path.pop(0)


APP = "/var/folders/PRIVATE_FIXTURE/session/Wrapper/2030.app"
EXE = "/private" + APP + "/2030"
BUNDLE = "org.example.island"
TITLE = "바람의 섬: 2030"


def record(tick=1, path=APP, rule_path=EXE):
    event = block(tick, path)
    event["eventMessage"] = (
        f"blocked {path} -> hidden.invalid:443 (rule: RULE: pid: all, path: {rule_path}, "
        "name: 2030, endpoint addr: hidden.invalid, endpoint port: 443, action: 0, type: 3, "
        "disabled: 0, creation: yesterday, expiration: never)")
    return event


def archive(duplicate=False):
    u = plistlib.UID
    rule = dict(path=u(7), action=u(8), type=u(9), endpointAddr=u(10), endpointPort=u(11), key=u(2))
    return {"$archiver": "NSKeyedArchiver", "$top": {"root": u(1)}, "$objects": [
        "$null", {"NS.keys": [u(2)], "NS.objects": [u(3)]}, BUNDLE,
        {"NS.keys": [u(4)], "NS.objects": [u(5)]}, "rules",
        {"NS.objects": [u(6)] * (2 if duplicate else 1)}, rule, EXE, 0, 3, "hidden.invalid", "443"]}


class Display(unittest.TestCase):
    def test_nfc_title_does_not_change_event_identity(self):
        filename = unicodedata.normalize("NFD", TITLE)
        path = "/Applications/" + filename + ".app/Contents/MacOS/" + filename
        raw = snapshot(block(path=path))
        for names in ([], ["--names"]):
            result = subprocess.check_output([CLI, "events", "recent", "--fixture-stdin", *names],
                                             input=raw, text=True)
            row = json.loads(result.splitlines()[0])
            self.assertEqual(row["app"], digest(path))
            self.assertEqual(row.get("name"), TITLE if names else None)
            self.assertNotIn("/Applications/", result)
        for bad in ("<@here>", "name:443", "name\nleak", "token: value"):
            self.assertEqual(label(bad), "[hidden]")

    def test_unique_wrapper_for_history_rules_and_desktop(self):
        records = events.parse(snapshot(*(record(n) for n in range(1, 123))).encode(), time.time())
        def lookup(*, wrappers):
            return review.decode(archive(), wrappers=wrappers)
        with patch.object(display, "bundled", return_value=Path("launcher")), \
                patch.object(review, "load", side_effect=lookup), \
                patch.object(display, "installed_name", return_value=TITLE) as resolve:
            shown = display.named_events(records)
            resolve.assert_called_once_with(Path("launcher"), BUNDLE, "2030")
            self.assertEqual({event.name for event in shown}, {TITLE})
            self.assertEqual([r.key for r in shown], [r.key for r in records])
            self.assertEqual({event.name for event in records}, {"2030.app"})
            for args in (["rules", "list"], ["rules", "inspect", digest(BUNDLE)], ["events", "recent"]):
                with patch.object(events, "read", return_value=records), \
                        patch.object(sys, "argv", [CLI, *args, "--names"]), \
                        patch.object(sys, "stdout", new_callable=io.StringIO) as out, \
                        self.assertRaises(SystemExit) as status:
                    runpy.run_path(CLI, run_name="__main__")
                self.assertEqual(status.exception.code or 0, 0)
                self.assertIn(TITLE, out.getvalue())
                for value in (BUNDLE, "PRIVATE_FIXTURE", "hidden.invalid"):
                    self.assertNotIn(value, out.getvalue())

    def test_desktop_uses_label_without_recording_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(display, "bundled", return_value=Path("launcher")), \
                    patch.object(display, "installed_name", return_value=TITLE), \
                    patch.object(review, "load", side_effect=lambda **kw: review.decode(archive(), **kw)), \
                    patch.object(events, "read", side_effect=lambda *a: events.parse(snapshot(record()).encode(), time.time())), \
                    patch("desktop.submit", return_value="native") as submit, \
                    patch.object(sys, "argv", [CLI, "events", "tail", "--notify", "--names", "--cycles", "1", "--state", tmp]), \
                    patch.object(sys, "stdout", new_callable=io.StringIO), self.assertRaises(SystemExit) as status:
                runpy.run_path(CLI, run_name="__main__")
            self.assertEqual(status.exception.code, 0)
            submit.assert_called_once()
            self.assertEqual(submit.call_args.args[1], TITLE)
            self.assertNotIn(TITLE.encode(), (Path(tmp)/"luluctl-v1.sqlite").read_bytes())

    def test_ambiguous_or_unrelated_rule_falls_back(self):
        records = events.parse(snapshot(record()).encode(), time.time())
        with patch.object(display, "bundled", return_value=Path("launcher")), \
                patch.object(display, "installed_name") as resolve:
            with patch.object(review, "load", side_effect=lambda **kw: review.decode(archive(True), **kw)):
                self.assertEqual(display.named_events(records), records)
            with patch.object(review, "load", side_effect=display.Problem("rules_unreadable")):
                self.assertEqual(display.named_events(records), records)
            other = record(rule_path=EXE.replace("session", "other"))
            self.assertIsNone(events.parse(snapshot(other).encode(), time.time())[0].wrapper)
            resolve.assert_not_called()

    def test_fixture_uses_no_private_archive_and_persists_no_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = snapshot(record())
            result = subprocess.check_output([CLI, "events", "recent", "--names", "--fixture-stdin"],
                                             input=data, text=True)
            self.assertEqual(json.loads(result.splitlines()[0])["name"], "2030.app")
            subprocess.check_output([CLI, "events", "tail", "--fixture-stdin", "--state", tmp],
                                    input=data, text=True)
            for value in (b"2030.app", b"PRIVATE_FIXTURE", b"hidden.invalid", BUNDLE.encode()):
                self.assertNotIn(value, (Path(tmp)/"luluctl-v1.sqlite").read_bytes())
