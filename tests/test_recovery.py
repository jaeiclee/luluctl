import dataclasses
import json
import os
from pathlib import Path
import plistlib
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from test_cli import CLI, block, snapshot

sys.path.insert(0, CLI)
import eligibility as e
import recovery
import studio
import spool
import triage
import routing
from common import Problem, digest
sys.path.pop(0)


PATH = "/Applications/Example.app/Contents/MacOS/Example"
KEY = "org.example.sample:Developer ID Application: Example (0123456789)"
HOST = "service.example.org"
UID = "12345678-1234-1234-1234-123456789ABC"
AID = "abcdefaa-1234-1234-1234-123456789ABC"
EXT = "/Library/SystemExtensions/FAKE/com.objective-see.lulu.extension"
ID = "b"*32


def archive(now, allow=None, deny=None, extra=None):
    objects = ["$null"]
    def put(value):
        objects.append(value)
        return plistlib.UID(len(objects)-1)
    def mapping(key, value):
        return put({"NS.keys": [put(key)], "NS.objects": [value]})
    shared = dict(path=PATH, key=KEY, isEndpointAddrRegex=0, endpointPort="443",
                  endpointAddr=HOST)
    rows = [dict(shared, action=1, type=3, uuid=AID), dict(shared, action=0, type=4, uuid=UID, endpointHost=HOST,
            creation={"NS.time": now - e.APPLE_EPOCH})]
    rows[0].update(allow or {})
    rows[1].update(deny or {})
    if extra:
        rows.append(dict(rows[1], **extra))
    refs = [put({k: put(v) for k, v in row.items()}) for row in rows]
    top = mapping(KEY, mapping("rules", put({"NS.objects": refs})))
    return plistlib.dumps({"$archiver": "NSKeyedArchiver", "$objects": objects,
                           "$top": {"root": top}}, fmt=plistlib.FMT_BINARY)


class TestEligibility(unittest.TestCase):
    def setUp(self):
        self.now = round(time.time(), 6)
        self.raw = archive(self.now)
        self.ev = e.Evidence(self.now, PATH, HOST, "443", 120, EXT, "(null)")
        self.armed = dict(since=self.now-20, permits=e.baseline(e.decode(self.raw)))

    def select(self, raw=None, ev=None, key=KEY):
        return e.select(raw or self.raw, ev or self.ev, key, self.armed, self.now)

    def test_exact_prior_and_new_passive(self):
        self.assertEqual(self.select().uid, UID)
        self.assertNotIn(PATH, repr(self.select()))
        raw = archive(self.now, allow=dict(endpointAddr="*", endpointPort="*"))
        self.armed["permits"] = e.baseline(e.decode(raw))
        self.assertEqual(self.select(raw).uid, UID)

    def test_wrong_scope_old_user_temporary_and_duplicate(self):
        for deny in ({"type": 3}, {"type": 0}, {"endpointHost": "wrong.test"}, {"endpointPort": "80"}, {"isDisabled": 1},
                     {"endpointAddr": "*"}, {"endpointAddr": "other.example.org"},
                     {"isEndpointAddrRegex": 1}, {"pid": 3}, {"expiration": {}},
                     {"creation": {"NS.time": self.now-100-e.APPLE_EPOCH}}, {"uuid": AID}):
            with self.subTest(deny=deny), self.assertRaises(Problem):
                self.select(archive(self.now, deny=deny))
        for allow in ({"uuid": UID}, {"type": 4}, {"path": "/tmp/fake"}, {"isDisabled": 1},
                      {"endpointPort": "53"}, {"endpointAddr": "other.example.org"}):
            with self.subTest(allow=allow), self.assertRaises(Problem):
                self.select(archive(self.now, allow=allow))
        for extra in (dict(type=3, endpointAddr="*"), dict(type=4)):
            with self.assertRaises(Problem):
                self.select(archive(self.now, extra=extra))
        with self.assertRaises(Problem):
            self.select(key="org.example.spoof")
        with self.assertRaises(Problem):
            self.select(ev=dataclasses.replace(self.ev, detail="RULE: type: 3"))
        with self.assertRaises(Problem):
            self.select(ev=dataclasses.replace(self.ev, at=self.now-200))

    def test_tracking_ip_and_invalid_targets(self):
        for name in ("sentry.io", "analytics.example.com", "ingest.invalid", "127.0.0.1",
                     "[::1]", "localhost", "host*name.org", "example.org/evil", "-x.org"):
            with self.assertRaises(Problem):
                e.endpoint(name+":443")
        with self.assertRaises(Problem):
            e.endpoint(HOST+":8080")

    def test_isolated_writer_delta(self):
        if not studio.WRITER.exists():
            self.skipTest("No local adapter")
        studio.writer()
        with tempfile.TemporaryDirectory() as folder:
            temp = Path(folder) / "fixture.plist"
            temp.write_bytes(self.raw)
            # Run only against the temporary fixture, as the ordinary user.
            self.assertNotEqual(os.getuid(), 0)
            subprocess.run([*studio.writer(), "--file", temp, "disable", "--key", KEY, "--uuid", UID],
                           check=True, capture_output=True)
            e.check_delta(self.raw, temp.read_bytes(), UID)
            self.assertEqual([r.get("isDisabled") for r in e.decode(temp.read_bytes())], [None, 1])
            with self.assertRaises(Problem):
                e.check_delta(archive(self.now, allow={"endpointAddr": "*"}), temp.read_bytes(), UID)

    def test_verdict_cannot_be_inferred_from_silence(self):
        plan = self.select()
        row = dict(processID=333, processImagePath=EXT, subsystem="com.objective-see.lulu",
                   eventMessage=f"[LULU] PROCESS: example, FLOW (endpoint): {HOST}:443, RULE: RULE: "
                                f"pid: all, path: {PATH}, name: Example, action: 1, type: 3, disabled: 0, "
                                "creation: now, expiration: never, verdict: 0")
        self.assertEqual(studio.verdict(plan, (333, EXT), json.dumps(row)), "allowed_observed")
        self.assertEqual(studio.verdict(plan, (120, EXT), json.dumps(row)), "readback_only")
        self.assertEqual(studio.verdict(plan, (333, EXT), ""), "readback_only")
        row.update(eventMessage=f"blocked {PATH} -> {HOST}:443 (rule: (null))")
        self.assertEqual(studio.verdict(plan, (333, EXT), json.dumps(row)), "blocked_again")


class TestCoordinator(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(self.db.close)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(spool.SCHEMA + recovery.TABLES)
        self.db.execute(triage.SCHEMA)
        routing.install(self.db)
        self.db.execute("INSERT INTO routing(id,state) VALUES(?,'candidate')",(ID,))
        self.now = round(time.time(), 6)
        self.raw = archive(self.now)
        self.cfg = dict(apple=True, hermes=True, dm="D123456789")
        self.db.execute("UPDATE repair_config SET armed=?,permits=?",
                        (self.now-5, json.dumps(e.baseline(e.decode(self.raw)))))
        self.armed = recovery.active(self.db)
        ev = e.Evidence(self.now, PATH, HOST, "443", 120, EXT, "(null)")
        self.plan = e.select(self.raw, ev, KEY, self.armed, self.now)
        self.order = []
        def mock(name, result):
            obj = patch(name, return_value=result)
            self.addCleanup(obj.stop)
            return obj.start()
        self.submit = mock("desktop.submit", "native")
        self.send = mock("triage.send", "sent")
        self.settings = mock("triage.settings", self.cfg)
        self.recheck = mock("studio.recheck", True)
        self.sleep = mock("recovery.time.sleep", None)
        self.apply = mock("studio.apply", (123, EXT))
        self.verify = mock("studio.observe", "readback_only")
        self.health = mock("studio.health", (111,(123,EXT)))
        self.disabled = mock("studio.disabled", True)

    def execute(self):
        recovery.execute(self.db, self.plan, ID, self.armed, self.cfg)
        return self.db.execute("SELECT state FROM repairs").fetchone()[0]

    def test_pre_notice_before_one_restart_and_cooldown(self):
        self.send.side_effect = lambda *args: self.order.append("dm") or "sent"
        self.submit.side_effect = lambda *args: self.order.append("banner") or "native"
        self.sleep.side_effect = lambda n: self.order.append(n)
        self.apply.side_effect = lambda *args: self.order.append("apply") or (123,EXT)
        self.assertEqual(self.execute(), "readback_only")
        self.assertEqual(self.order, ["dm", "banner", 20, "apply", "dm"])
        self.assertIn("재시작", self.send.call_args_list[0].args[1])
        self.assertNotIn(HOST, repr(self.send.call_args_list))
        self.assertNotIn(PATH, repr(self.send.call_args_list))
        self.execute()
        self.apply.assert_called_once()
        other = dataclasses.replace(self.plan, ref="another")
        self.assertFalse(recovery.reserve(self.db, other, ID, self.armed, self.now+3600))
        self.assertFalse(recovery.reserve(self.db, self.plan, ID, self.armed, self.now+86400))

    def test_question_reserved_before_recovery_prevents_restart(self):
        self.db.execute("UPDATE routing SET state='question'")
        recovery.execute(self.db, self.plan, ID, self.armed, self.cfg)
        self.send.assert_not_called()
        self.apply.assert_not_called()

    def test_requested_recovery_revalidates_before_one_restart(self):
        import buttons
        self.cfg["owner_details"]=True
        self.db.execute(buttons.SCHEMA)
        self.db.execute("INSERT INTO incidents(id,first,app,total,status) VALUES(?,?,?,1,'dm')",(ID,self.now,"app"))
        self.db.execute("INSERT INTO reviews(id,policy,dm,done,target,apple,hermes) VALUES(?,?,'sent',1,'other','keep','verify')",
                        (ID,triage.fingerprint(self.cfg)))
        self.db.execute("UPDATE routing SET state='requested'")
        self.db.execute("INSERT INTO buttons VALUES('k',?,'u','t',?,'restore',0)",(ID,self.now+300))
        self.db.execute("INSERT INTO owner_requests VALUES(?,?,?,'requested')",(ID,"invalid",self.now+60))
        with patch("recovery.candidate",return_value=self.plan):
            recovery.poll(self.db,self.armed,self.now)
            self.apply.assert_not_called()
            self.assertEqual(self.db.execute("SELECT state FROM routing").fetchone()[0],"question")
            self.db.execute("UPDATE routing SET state='requested'")
            self.db.execute("UPDATE owner_requests SET state='requested',proof=?",(recovery.proof(self.plan),))
            self.health.side_effect=[(111,(120,EXT)),(111,(123,EXT))]
            recovery.poll(self.db,self.armed,self.now)
            self.apply.assert_called_once()
            self.assertEqual(self.db.execute("SELECT state FROM repairs").fetchone()[0],"readback_only")

    def test_no_ack_no_restart(self):
        self.send.return_value = "unconfirmed"
        self.assertEqual(self.execute(), "notice_failed")
        self.send.assert_called_once()
        self.apply.assert_not_called()

    def test_no_native_banner_no_restart(self):
        self.submit.return_value = "script"
        self.assertEqual(self.execute(), "notice_failed")
        self.send.assert_called_once()
        self.apply.assert_not_called()

    def test_cancel_during_grace(self):
        self.sleep.side_effect = lambda n: self.db.execute("UPDATE repair_config SET armed=0")
        self.assertEqual(self.execute(), "cancelled")
        self.apply.assert_not_called()

    def test_ambiguous_failure_latches_even_across_day(self):
        self.apply.side_effect = Problem("unknown")
        self.assertEqual(self.execute(), "failed")
        self.assertFalse(recovery.reserve(self.db, dataclasses.replace(self.plan,ref="new"), ID,
                                          self.armed, self.now+86400))
        self.execute()
        self.apply.assert_called_once()

    def test_live_evidence_and_veto(self):
        row = block(path=PATH, at=self.now)
        row.update(processID=120, processImagePath=EXT,
                   eventMessage=f"blocked {PATH} -> {HOST}:443 (rule: (null))")
        data = snapshot(row).encode()
        event = recovery.events.parse(data, self.now)[0]
        incident = digest("incident:" + event.key)
        self.db.execute("INSERT INTO incidents(id,app,first,last,total,status) VALUES(?,?,?,?,1,'reviewing')",
                        (incident,event.app,event.at,event.at))
        self.db.execute("INSERT INTO routing(id,state) VALUES(?,'candidate')",(incident,))
        self.db.execute("""INSERT INTO reviews(id,policy,apple,hermes,target,dm,done)
                        VALUES(?,?,'keep','verify','other','waiting',1)""",(incident,triage.fingerprint(self.cfg)))
        with patch("events.snapshot",return_value=data), patch("studio.identity",return_value=KEY), \
                patch.object(Path,"read_bytes",return_value=self.raw):
            recovery.poll(self.db,self.armed,self.now)
            self.apply.assert_not_called()
            self.db.execute("UPDATE reviews SET apple='verify'")
            recovery.poll(self.db,self.armed,self.now)
            self.apply.assert_called_once()


class TestApplyBoundary(unittest.TestCase):
    def test_simulated_one_apply_and_process_readback(self):
        now = time.time()
        raw = archive(now)
        armed = dict(since=now-10, permits=e.baseline(e.decode(raw)))
        event = e.Evidence(now, PATH, HOST, "443", 222, EXT, "(null)")
        plan = e.select(raw, event, KEY, armed, now)
        with tempfile.TemporaryDirectory() as d:
            temp = Path(d) / "rules.plist"
            temp.write_bytes(raw)
            actions = []
            def execute(*cmd, **kwargs):
                if cmd[0] == "/usr/bin/open":
                    actions.append("restore-ui")
                    return "", ""
                self.assertEqual(cmd[:4], ("/usr/bin/sudo", "-n", "/usr/bin/python3", str(studio.WRITER)))
                if cmd[4] == "disable":
                    self.assertEqual(cmd[5:], ("--key",KEY,"--uuid",UID))
                    actions.append("disable")
                    data = plistlib.loads(temp.read_bytes())
                    objects = data["$objects"]
                    target = next(r for r in objects if isinstance(r,dict) and "uuid" in r
                                  and objects[int(r["uuid"])] == UID)
                    target["isDisabled"] = plistlib.UID(len(objects))
                    objects.append(1)
                    temp.write_bytes(plistlib.dumps(data,fmt=plistlib.FMT_BINARY))
                    return "disabled uuid="+UID, ""
                self.assertEqual(cmd[4:], ("reload","--force"))
                actions.append("one-restart")
                return "respawned", ""
            with patch.object(studio, "ARCHIVE", temp), patch.object(studio, "run", side_effect=execute), \
                    patch.object(studio, "writer", return_value=["/usr/bin/python3",str(studio.WRITER)]), \
                    patch.object(studio, "identity", return_value=KEY), patch.object(studio, "guard"), \
                    patch.object(studio, "recheck", return_value=(111,(222,EXT),raw)), \
                    patch.object(studio, "health", return_value=(112,(223,EXT))), \
                    patch.object(studio, "process", side_effect=lambda is_ext: (222,EXT) if is_ext else (111,"gui")), \
                    patch("studio.os.kill", side_effect=[None,ProcessLookupError()]) as signals, \
                    patch("studio.time.sleep"):
                self.assertEqual(studio.apply(plan,armed,lambda: True), (223,EXT))
                self.assertEqual(actions, ["disable","one-restart","restore-ui"])
                self.assertEqual(signals.call_args_list[0].args, (111,studio.signal.SIGTERM))
                signals.side_effect = [None,ProcessLookupError()]
                with self.assertRaises(Problem):
                    studio.apply(plan,armed,lambda: True)
                self.assertEqual(actions[-2:], ["restore-ui","restore-ui"])
                self.assertEqual(actions.count("one-restart"), 1)

    def test_multiple_process_matches_refused(self):
        def response(*cmd):
            if cmd[0] == "/bin/ps":
                return "/Library/SystemExtensions/" + ("A"*36) + "/com.objective-see.lulu.extension.systemextension/Contents/MacOS/com.objective-see.lulu.extension",""
            return ("123 456" if "-f" in cmd else "123"), ""
        with patch.object(studio, "run", side_effect=response), self.assertRaisesRegex(Problem, "ambiguous_reload"):
            studio.process(True)

class CommandSurface(unittest.TestCase):
    def test_only_installed_command_can_operate(self):
        for action in (["monitor"], ["repair","arm"], ["repair","off"], ["repair","status"],
                       ["repair","check"]):
            result = subprocess.run([CLI,*action],text=True,capture_output=True,timeout=4)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(json.loads(result.stderr)["issue"], "installed_user_bundle_only")
