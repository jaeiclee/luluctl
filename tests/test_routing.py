import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from test_cli import APP, CLI, block, snapshot

sys.path.insert(0, CLI)
import desktop
import eligibility
import review
import events
import routing
import spool
import triage
sys.path.pop(0)


def manual(tick=1):
    row = block(tick)
    row["eventMessage"] = (f"blocked {APP} -> 192.0.2.4:443 (rule: RULE: pid: all, path: {APP}, "
                           "name: Widget, endpoint addr: o123.ingest.us.sentry.io, endpoint port: 443, "
                           "action: 0, type: 3, disabled: 0, creation: yesterday, expiration: never)")
    return row


class Routing(unittest.TestCase):
    def setUp(self):
        self.cfg = triage.policy(True, True, "D123456789")
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        folder = self.home / "Library/Application Support/luluctl"
        folder.parent.mkdir(parents=True)
        self.db = self.enterContext(spool.connect(folder, "desktop", "unified-log"))
        self.db.execute(triage.SCHEMA)
        routing.install(self.db)
        def mock(name, result):
            return self.enterContext(patch(name, return_value=result))
        mock("triage.settings", self.cfg)
        mock("triage.inspect_rules", (1,2))
        self.dm = mock("triage.send","sent")
        self.ai = mock("triage.evaluate","keep")
        self.banner = mock("desktop.submit","native")

    def cli(self, *args, code=0):
        result = subprocess.run([CLI,"review",*args],env=dict(os.environ,HOME=str(self.home)),
                                capture_output=True,text=True,timeout=5)
        self.assertEqual(result.returncode, code, result.stderr)
        output = result.stdout + result.stderr
        for private in ("Widget", "sentry.io", "192.0.2", APP, self.cfg["dm"]):
            self.assertNotIn(private,output)
        return json.loads(output)

    def add(self,*rows):
        records = events.parse(snapshot(*rows),time.time())
        now = time.time()
        records = routing.confirm_manual(records)
        batch,_ = spool.ingest(self.db,records,now,now,triage.enqueue,routing.group)
        desktop.drain(self.db,records,True)
        return list(batch)

    def process(self):
        while item := triage.take(self.db,self.cfg):
            triage.process(self.db,self.cfg,item)
        while triage.dispatch(self.db,self.cfg):
            pass
        desktop.drain(self.db,[],False)

    def test_intentional_sentry_ip_burst_never_hides_unrelated_block(self):
        ref = events.rule_ref(APP,"o123.ingest.us.sentry.io","443")
        with patch("routing.confirmed_denies",return_value={ref}):
            key, = self.add(*(manual(i) for i in range(240)))
        self.process()
        row = self.cli("show",key[:8])
        self.assertEqual((row["lane"],row["target"],row["total"]),("manual","unverified",240))
        self.assertEqual(self.ai.call_count,2)
        self.dm.assert_not_called()
        self.banner.assert_not_called()
        self.cli("decide",key[:8],"investigate",code=2)
        other, = self.add(block(300))
        self.process()
        self.assertEqual(self.cli("show",other)["state"],"question")
        self.dm.assert_called_once()
        self.banner.assert_not_called()

    def test_keep_exact_scope_only_and_single_answer(self):
        key, = self.add(block())
        self.process()
        short = key[:8]
        self.assertTrue(self.cli("decide",short,"keep")["remembered"])
        self.cli("decide",short,"investigate",code=2)
        muted, = self.add(block(2))
        self.assertEqual(self.cli("show",muted)["lane"],"muted")
        other = block(3)
        other["eventMessage"] = other["eventMessage"].replace("hidden.invalid","other.invalid")
        new, = self.add(other)
        self.process()
        self.assertEqual(self.dm.call_count,2)
        self.assertFalse(self.cli("decide",new,"investigate")["firewall_changed"])
        self.assertEqual(self.add(other,dict(other,machTimestamp=4)),[])
        self.cli("decide",short,"allow",code=2)
        self.banner.assert_not_called()

    def test_uncertain_delivery_only_one_fallback(self):
        self.dm.return_value = "unconfirmed"
        key, = self.add(block())
        self.banner.assert_not_called()
        self.process()
        self.process()
        self.dm.assert_called_once()
        self.banner.assert_called_once()
        self.assertIn(key[:8], self.banner.call_args.args[1])
        self.assertEqual(self.cli("show",key)["status"],"native")

    def test_model_stall_then_late_verdict_does_not_restart(self):
        key, = self.add(block())
        self.db.execute("UPDATE incidents SET first=first-31")
        routing.expire(self.db)
        self.assertTrue(triage.dispatch(self.db,self.cfg))
        self.ai.return_value = "verify"
        self.process()
        self.assertEqual(self.cli("show",key)["state"],"question")
        self.dm.assert_called_once()
        self.banner.assert_not_called()
        self.db.execute("UPDATE routing SET answer_deadline=0")
        self.cli("decide",key,"keep",code=2)

    def test_stale_and_interrupted_send(self):
        key, = self.add(block())
        self.db.execute("UPDATE routing SET state='sending',changed=0")
        routing.expire(self.db)
        self.process()
        self.dm.assert_not_called()
        self.banner.assert_called_once()
        other, = self.add(block(2,path="/other/tool"))
        self.db.execute("UPDATE incidents SET first=first-125 WHERE id=?",(other,))
        routing.expire(self.db)
        self.process()
        self.assertEqual(self.cli("show",other)["status"],"expired")
        self.dm.assert_not_called()
        self.banner.assert_called_once()

    def test_keyword_consensus_cannot_suppress_question(self):
        row = block()
        row["eventMessage"] = f"blocked {APP} -> metrics.invalid:443 (rule: (null))"
        key, = self.add(row)
        self.process()
        self.assertEqual(self.cli("show",key)["state"],"question")
        self.dm.assert_called_once()
        self.assertIn("자동 처리를 보류",self.dm.call_args.args[1])
        self.assertNotIn("차단 유지 권장",self.dm.call_args.args[1])
        self.assertIn("target=unverified",self.ai.call_args.args[1])
        self.banner.assert_not_called()

    def test_repair_candidate(self):
        self.ai.return_value = "verify"
        row = block(2)
        row["eventMessage"] = row["eventMessage"].split("(rule:")[0] + "(rule: (null))"
        candidate, = self.add(row)
        self.process()
        self.assertEqual(self.cli("show",candidate)["state"],"candidate")
        self.dm.assert_not_called()
        self.banner.assert_not_called()
        self.db.execute("UPDATE routing SET changed=0 WHERE id=?",(candidate,))
        routing.expire(self.db)
        self.process()
        self.dm.assert_called_once()
        self.banner.assert_not_called()

    def test_unknown_service_keeps_one_question_for_burst(self):
        self.ai.return_value = "verify"
        rows = []
        for tick, host in enumerate(("analytics.example.org", "metrics.example.org",
                                     "o123.ingest.us.sentry.io", "telemetry.example.org")):
            row = block(tick)
            row["eventMessage"] = f"blocked {APP} -> {host}:443 (rule: (null))"
            rows.append(row)
        key, = self.add(*rows)
        self.process()
        self.dm.assert_called_once()
        self.assertEqual(self.cli("show", key)["state"], "question")
        self.assertEqual(self.cli("show", key)["total"], 4)
        for host in ("analytics", "sentry.io", "example.org"):
            self.assertNotIn(host, self.dm.call_args.args[1])

    def test_manual_claim_requires_unique_active_archive_match(self):
        deny = dict(path=APP, type=3, action=0, uuid="fixture", isEndpointAddrRegex=0,
                    endpointAddr="o123.ingest.us.sentry.io", endpointPort="443")
        rows = events.parse(snapshot(manual()), time.time())
        with patch.object(Path, "read_bytes", return_value=b"archive"):
            for records, expected in (([deny], True), ([], False), ([deny,deny],False),
                                      ([dict(deny,isDisabled=1)], False), ([dict(deny,action=1)],False),
                                      ([dict(deny,type=4)],False), ([dict(deny,path="/other")], False),
                                      ([dict(deny,endpointPort="53")],False),
                                      ([dict(deny,expiration={})],False)):
                with patch.object(eligibility,"decode",return_value=records):
                    verified, = routing.confirm_manual(rows)
                    self.assertEqual(verified.manual,expected)

    def test_ambiguous_manual_rule_stays_visible(self):
        for old,new in (("192.0.2.4:443","192.0.2.4:53"), ("192.0.2.4","other.example"),
                        ("pid: all","pid: 123"),("path: "+APP,"path: /other"),
                        ("expiration: never","expiration: soon"), ("disabled: 0","disabled: 1")):
            item = manual()
            item["eventMessage"] = item["eventMessage"].replace(old,new)
            event, = events.parse(snapshot(item),time.time())
            self.assertIsNone(event.rule_ref)
            self.assertEqual(event.target,"unverified")
        with patch.object(routing,"confirmed_denies",side_effect=OSError), patch("common.emit") as issue:
            key, = self.add(manual())
            issue.assert_called_once()
        self.process()
        self.assertEqual(self.cli("show",key)["state"],"question")
        self.dm.assert_called_once()

    def test_legacy_quiet_cannot_swallow_new_event(self):
        key, = self.add(block())
        self.db.execute("UPDATE routing SET lane='telemetry',state='quiet'")
        self.db.execute("UPDATE incidents SET status='quiet'")
        self.db.execute("UPDATE reviews SET done=1,dm='quiet',target='telemetry'")
        new, = self.add(block(2))
        self.assertNotEqual(new,key)
        self.process()
        self.dm.assert_called_once()
        self.db.execute("UPDATE routing SET lane='other' WHERE id=?",(new,))
        self.assertEqual(self.add(block(3)),[])
        self.process()
        self.dm.assert_called_once()

    def test_pending_question_groups_changed_classification_without_muting_other_peer(self):
        first = block(1)
        first["eventMessage"] = f"blocked {APP} -> service.invalid:443 (rule: (null))"
        key, = self.add(first)
        self.process()
        self.assertEqual(self.cli("show",key)["lane"],"other")
        second = block(2)
        second["eventMessage"] = f"blocked {APP} -> metrics.invalid:443 (rule: (null))"
        self.assertEqual(self.add(second),[])
        self.process()
        self.dm.assert_called_once()
        self.assertEqual(self.cli("show",key)["total"],2)
        self.cli("decide",key,"keep")
        fresh, = self.add(dict(second,machTimestamp=3))
        self.process()
        self.assertEqual(self.cli("show",fresh)["state"],"question")
        self.assertEqual(self.dm.call_count,2)

    def test_keep_survives_pruning_until_forgotten(self):
        incident, = self.add(block())
        self.process()
        self.cli("decide",incident[:8],"keep")
        self.db.execute("DELETE FROM incidents")
        self.db.execute("UPDATE routing SET changed=0")
        routing.expire(self.db)
        self.assertEqual(self.cli("remembered")["id"],incident)
        muted, = self.add(block(2))
        self.assertEqual(self.cli("show",muted)["lane"],"muted")
        self.cli("forget",incident[:8])
        fresh, = self.add(block(3))
        self.process()
        self.assertEqual(self.cli("show",fresh)["state"],"question")
