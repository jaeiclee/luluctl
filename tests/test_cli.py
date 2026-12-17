import concurrent.futures
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
CLI = str(ROOT / "luluctl")
SECRET = "PRIVATE_FIXTURE"
APP = f"/Users/{SECRET}/Widget.app/Contents/MacOS/Widget"


def block(tick=1, path=APP, at=None):
    stamp = datetime.fromtimestamp(at or time.time(), timezone.utc)
    return dict(eventType="logEvent", subsystem="com.objective-see.lulu",
                timestamp=stamp.strftime("%Y-%m-%d %H:%M:%S.%f%z"),
                machTimestamp=tick, bootUUID="fake-boot",
                processImagePath="/fake/com.objective-see.lulu.extension",
                formatString="blocked %{public}@ -> %{public}@ (rule: %{public}@)",
                eventMessage=f"blocked {path} -> hidden.invalid:443 (rule: RULE: pid: 2, path: {path}, action: 0)")


def snapshot(*rows):
    return "".join(json.dumps(x) + "\n" for x in (*rows, dict(finished=1, count=len(rows))))


class Commands(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.folder = Path(directory.name)
        self.state = ["--state", str(self.folder), "--consumer", "reader-one"]
        self.database = self.folder / "luluctl-v1.sqlite"

    def call(self, *args, data="", code=0):
        r = subprocess.run([CLI, *args], input=data, text=True, capture_output=True, timeout=8)
        for value in (SECRET, "hidden.invalid", "RULE:", "/Users/", "Traceback"):
            self.assertNotIn(value, r.stdout + r.stderr)
        self.assertEqual(r.returncode, code, r.stderr)
        if code == 2:
            self.assertFalse(r.stdout)
            return json.loads(r.stderr)["issue"]
        if code == 0:
            self.assertFalse(r.stderr)
        return [json.loads(line) for line in r.stdout.splitlines()]

    def events(self, name, *args, **kw):
        return self.call("events", name, *self.state, *args, **kw)

    def tail(self, *rows, **kw):
        return self.events("tail", "--fixture-stdin", data=snapshot(*rows), **kw)

    def sql(self, statement, params=()):
        db = sqlite3.connect(self.database)
        try:
            with db:
                return db.execute(statement, params).fetchall()
        finally:
            db.close()

    def test_history_is_not_delivery(self):
        old = block(at=time.time() - 60)
        history = self.call("events", "recent", "--fixture-stdin", data=snapshot(old, old))
        self.assertEqual(history[0]["total"], 1)
        self.assertEqual(history[0]["kind"], "history")
        self.assertFalse(self.database.exists())
        self.assertEqual(self.tail(old), [])
        self.assertEqual(self.events("next"), [])

    def test_first_burst_overlap_restart_and_separate_paths(self):
        self.tail()
        batch = [block(i) for i in range(240)]
        first = self.tail(batch[0])
        self.assertEqual(len(first), 1)
        self.assertNotIn("name", first[0])
        self.assertEqual(self.tail(*batch, *batch), [])
        other = block(300, f"/other/{SECRET}/Widget")
        self.assertEqual(len(self.tail(*batch, other)), 1)
        self.assertEqual(self.tail(other), [])
        result = self.events("status")[0]
        self.assertEqual(sorted(x["total"] for x in result["incidents"]), [1, 240])
        self.assertEqual(result["counts"], {"pending": 2})
        self.assertEqual(self.database.stat().st_mode & 0o777, 0o600)
        for word in (b"Widget", b"hidden.invalid", SECRET.encode(), b"RULE:", b"/Users/"):
            self.assertNotIn(word, self.database.read_bytes())

    def test_stopped_scan_and_no_valid_snapshot(self):
        self.events("tail", "--fixture-stdin", data="", code=2)
        status, = self.events("status", code=1)
        self.assertIn("no_complete_scan", status["issues"])
        self.tail()
        self.sql("UPDATE config SET cursor=cursor-16")
        status, = self.events("status", code=1)
        self.assertIn("scan_stale_or_clock_changed", status["issues"])
        self.tail()
        self.assertEqual(self.events("status")[0]["issues"], [])

    def test_sleep_and_backfill(self):
        self.tail()
        self.sql("UPDATE config SET origin=origin-2000,cursor=cursor-1000")
        stale, fresh = block(1, at=time.time()-121), block(2, at=time.time()-60)
        self.assertEqual(len(self.tail(stale, fresh, code=1)), 1)
        self.assertEqual(self.tail(stale, fresh), [])
        self.assertEqual(self.sql("SELECT total FROM incidents"), [(1,)])
        self.sql("UPDATE incidents SET first=first-121")
        self.assertEqual(self.events("next", code=2), "undelivered_check_status")
        self.assertEqual(self.events("status", code=1)[0]["counts"], {"expired": 1})

    def test_no_healthy_or_allowed_alert(self):
        self.tail()
        normal = dict(block(), formatString="allowed", eventMessage="allowed /app")
        self.assertEqual(self.tail(normal), [])
        self.assertEqual(self.events("next"), [])

    def test_malformed_denied_redacted_no_advance(self):
        self.tail()
        old = self.sql("SELECT cursor FROM config")
        record = block()
        for data, issue in [
                ("", "missing_snapshot"), ("{"+SECRET, "broken_json"),
                (json.dumps(record), "missing_footer"),
                (snapshot(dict(record, eventMessage="<private>")), "redacted"),
                (snapshot(dict(record, timestamp=None)), "missing_field"),
                (snapshot(dict(record, formatString="changed")), "unknown_block_format"),
                (snapshot(dict(record, processImagePath="other")), "unknown_block_format"),
                (snapshot().replace('"count": 0', '"count": 1'), "incomplete_snapshot")]:
            self.assertEqual(self.events("tail", "--fixture-stdin", data=data, code=2), issue)
            self.assertEqual(self.sql("SELECT cursor FROM config"), old)
        self.assertEqual(len(self.tail(record)), 1)

    def test_consumer_failure_then_only_one_success(self):
        self.tail()
        alert, = self.tail(block())
        self.assertEqual(self.call("events", "next", "--state", str(self.folder),
                                   "--consumer", "reader-two", code=2), "wrong_consumer_or_version")
        self.assertEqual(self.events("ack", alert["id"], "0", code=2), "invalid_or_expired_lease")
        first, = self.events("next")
        self.assertEqual(first["kind"], "blocked")
        self.assertEqual(first["source"], "fixture")
        self.assertEqual(self.events("next"), [])
        self.events("fail", first["id"], "1")
        self.assertEqual(self.events("next"), [])
        self.events("ack", first["id"], "1", code=2)
        time.sleep(2)
        retry, = self.events("next")
        self.assertEqual(retry["id"], first["id"])
        self.assertEqual(retry["attempt"], 2)
        self.events("ack", first["id"], "1", code=2)
        self.events("ack", first["id"], "2")
        self.events("ack", first["id"], "2", code=2)
        self.assertEqual(self.tail(block(2)), [])
        self.assertEqual(self.events("next"), [])
        self.assertEqual(self.events("status")[0]["counts"], {"acked": 1})

    def test_atomic_and_concurrent_claim(self):
        self.tail()
        row = block()
        old = self.sql("SELECT cursor FROM config")
        self.sql("CREATE TRIGGER stop BEFORE UPDATE ON config BEGIN SELECT RAISE(ABORT,'stop'); END")
        self.tail(row, code=2)
        self.assertEqual(self.sql("SELECT cursor FROM config"), old)
        self.assertFalse(self.sql("SELECT * FROM seen"))
        self.assertFalse(self.sql("SELECT * FROM incidents"))
        self.sql("DROP TRIGGER stop")
        self.tail(row)
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            self.assertEqual(sorted(map(len, pool.map(self.events, ["next", "next"]))), [0, 1])
        for attempt in (2, 3):
            self.sql("UPDATE incidents SET due=0")
            item, = self.events("next")
            self.assertEqual(item["attempt"], attempt)
        self.events("fail", item["id"], "3", code=1)
        self.events("next", code=2)
        self.assertEqual(self.events("status", code=1)[0]["counts"], {"failed": 1})

    def test_fixture_never_merges_with_live(self):
        self.tail()
        self.assertEqual(self.events("tail", "--cycles", "1", code=2), "source_mismatch")
        self.folder.chmod(0o755)
        self.assertEqual(self.events("next", code=2), "need_private_directory")

    def test_no_mutation_commands(self):
        for option in ("allow", "silent", "reload", "kill", "open", "delete"):
            self.call("rules", option, code=2)
            self.call("events", option, code=2)


if __name__ == "__main__":
    unittest.main()
