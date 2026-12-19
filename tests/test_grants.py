"""Drive the two installed entry points against a private state and synthetic rules only."""
import io
import json
import os
from pathlib import Path
import plistlib
import runpy
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from test_cli import CLI, block, snapshot
from test_recovery import PATH, KEY, HOST, EXT, UID, archive
sys.path.insert(0,CLI)
import buttons, eligibility, events, recovery, review, routing, spool, studio, triage
from common import digest, Problem
sys.path.pop(0)


def first_contact(at, **changes):
    raw = plistlib.loads(archive(at, deny=changes))
    # Remove the fixture's user permit. Only a passive block is reachable.
    array = next(o for o in raw["$objects"] if isinstance(o,dict) and list(o)==["NS.objects"])
    array["NS.objects"].pop(0)
    objects=raw["$objects"]
    entry=next(o for o in objects if isinstance(o,dict) and "NS.keys" in o and objects[int(o["NS.keys"][0])]=="rules")
    entry["NS.keys"].append(plistlib.UID(len(objects)))
    objects.append("paths")
    entry["NS.objects"].append(plistlib.UID(len(objects)))
    objects.append({"NS.objects":[objects[int(array["NS.objects"][0])]["path"]]})
    return plistlib.dumps(raw,fmt=plistlib.FMT_BINARY)


class Grant(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.file = self.root/"fixture.plist"
        self.now = round(time.time()-2,6)
        self.file.write_bytes(first_contact(self.now))
        self.assertEqual(eligibility.baseline(eligibility.decode(self.file.read_bytes())),[])
        self.cfg=triage.policy(True,True,"D123456789",True)
        self.api=Mock()
        ack=dict(channel=self.cfg["dm"],ts="123.456",ok=True)
        self.api.chat_postMessage.return_value=ack
        self.api.chat_update.return_value=ack
        self.db=self.enterContext(spool.connect(self.root,"desktop","unified-log"))
        self.db.executescript(recovery.TABLES)
        self.db.execute(triage.SCHEMA)
        routing.install(self.db)
        self.db.execute("UPDATE repair_config SET armed=?",(self.now-50,))
        self.armed=recovery.active(self.db)
        self.event=block(path=PATH,at=self.now)
        self.event.update(processID=222,processImagePath=EXT,
                          eventMessage=f"blocked {PATH} -> {HOST}:443 (rule: (null))")
        record=events.parse(snapshot(self.event),time.time())[0]
        self.ident=digest("incident:"+record.key)
        self.db.execute("INSERT INTO incidents(id,app,first,last,total,status) VALUES(?,?,?,?,1,'sending')",
                        (self.ident,record.app,self.now,self.now))
        self.db.execute("INSERT INTO routing VALUES(?,?,?,'sending',?,?)",
                        (self.ident,record.scope,record.target,self.now,self.now+86400))
        self.db.execute("""INSERT INTO reviews(id,policy,apple,hermes,category,target,allows,blocks,dm,done)
                        VALUES(?,?,'keep','keep','application','other',0,1,'sent',1)""",
                        (self.ident,triage.fingerprint(self.cfg)))
        self.enterContext(patch.dict(sys.modules,hermes_bootstrap=Mock()))
        self.enterContext(patch.object(triage,"STATE",self.root))
        self.enterContext(patch.object(studio,"ARCHIVE",self.file))
        self.enterContext(patch.object(review,"ARCHIVE",self.file))
        self.enterContext(patch("events.snapshot",side_effect=lambda n:snapshot(self.event).encode()))
        self.enterContext(patch("buttons.client",return_value=(self.api,"owner")))
        self.enterContext(patch("triage.settings",return_value=self.cfg))
        self.enterContext(patch("studio.guard"))
        self.enterContext(patch("studio.privileges"))
        self.enterContext(patch("studio.grant_preflight"))
        self.identity=self.enterContext(patch("studio.identity",return_value=KEY))
        self.banner=self.enterContext(patch("desktop.submit",return_value="native"))
        self.send=self.enterContext(patch("triage.send",side_effect=AssertionError("extra DM")))
        self.apply=self.enterContext(patch("studio.apply",side_effect=AssertionError("unplanned write")))
        self.health=self.enterContext(patch("studio.health",return_value=(111,(222,EXT))))
        self.enterContext(patch("studio.observe",return_value="readback_only"))

    def cli(self,mode,payload,expected=0):
        with patch.object(sys,"argv",[CLI,mode]), patch.object(sys,"stdin",io.StringIO(json.dumps(payload))), \
                patch.object(sys,"stdout",io.StringIO()),patch.object(sys,"stderr",io.StringIO()) as err, \
                patch.object(sys,"path",sys.path.copy()), self.assertRaises(SystemExit) as status:
            runpy.run_path(CLI,run_name="__main__")
        self.assertEqual(status.exception.code or 0,expected,err.getvalue())

    def offer(self):
        self.cli("_blocks",dict(id=self.ident))
        self.db.execute("UPDATE routing SET state='question'")
        card=self.api.chat_postMessage.call_args.kwargs
        control=card["blocks"][2]["elements"][0]
        self.assertNotIn(PATH,str(card))
        self.assertNotIn("Mac에서",card["text"])
        return dict(user="owner",dm=self.cfg["dm"],ts="123.456",
                    action=control["action_id"],key=control["value"])

    def tick(self,n):
        if n==1:
            recovery.poll(self.db,self.armed,time.time())

    def test_new_app_click_only_once_through_cli_and_real_fixture_writer(self):
        if not studio.WRITER.exists():
            self.skipTest("pinned writer unavailable")
        self.assertNotEqual(os.getuid(),0)
        item=self.offer()
        self.assertEqual(item["action"],"luluctl_allow_v4")
        self.assertIn(HOST+":443",self.api.chat_postMessage.call_args.kwargs["text"])
        self.assertNotIn(HOST,str(list(self.db.iterdump())))
        self.assertIsNone(recovery.active(self.db).get("grant"))
        actions=[]
        def run(*cmd,**kw):
            if cmd[0]=="/usr/bin/open":
                actions.append("open")
                return "",""
            self.assertEqual(cmd[:4],("/usr/bin/sudo","-n",*studio.writer()))
            if cmd[4]=="reload":
                self.assertEqual(cmd[5:],("--force",))
                actions.append("reload")
                self.health.return_value=(112,(333,EXT))
                return "respawned",""
            self.assertEqual(cmd[4:],("add","--key",KEY,"--path",PATH,"--action","allow",
                                       "--addr",HOST,"--port","443","--match","exact"))
            self.assertIn("재시작",self.api.chat_update.call_args.kwargs["text"])
            self.banner.assert_called_once()
            actions.append("add")
            result=subprocess.run([*studio.writer(),"--file",self.file,*cmd[4:]],
                                  check=True,capture_output=True,text=True)
            return result.stdout,""
        self.apply.side_effect=REAL_APPLY
        with patch("studio.run",side_effect=run),patch("studio.time.sleep",side_effect=self.tick), \
             patch("studio.os.kill",side_effect=[None,ProcessLookupError()]), \
             patch("studio.process",side_effect=lambda ext:(222,EXT) if ext else (111,"gui")):
            self.cli("_button",item)
            self.cli("_button",item)
            self.assertNotIn(20,[call.args[0] for call in time.sleep.call_args_list])
        self.assertEqual(actions,["add","reload","open"])
        self.assertGreater(recovery.restart_wait(self.db,time.time()),50)
        self.api.chat_postMessage.assert_called_once()
        self.assertEqual(self.api.chat_update.call_count,2)
        self.assertTrue(all(c.kwargs["ts"]==item["ts"] for c in self.api.chat_update.call_args_list))
        self.assertIn("허용 규칙을 추가",self.api.chat_update.call_args.kwargs["text"])
        self.send.assert_not_called()
        self.assertEqual(tuple(self.db.execute("SELECT state,receipt FROM repairs").fetchone()),
                         ("readback_only","sent"))
        rules=eligibility.decode(self.file.read_bytes())
        self.assertEqual([(r["type"],r["action"]) for r in rules],[(4,0),(3,1)])
        self.assertEqual(rules[0]["uuid"],UID)
        self.assertEqual(len(list(self.root.glob("*.bak-*"))),1)

    def test_no_automatic_new_grants_or_substituted_actions(self):
        row=routing.lookup(self.db,self.ident)
        self.assertIsNone(recovery.candidate(row,self.armed,time.time()))
        plan=recovery.candidate(row,self.armed,time.time(),grant=True)
        item=self.offer()
        self.db.execute("UPDATE routing SET state='candidate'")
        self.assertFalse(recovery.reserve(self.db,plan,self.ident,self.armed,time.time()))
        self.db.execute("UPDATE routing SET state='question'")
        for wrong in [dict(user="other"),dict(dm="D000000000"),dict(ts="123.123"),dict(key="a"*32)]:
            self.cli("_button",dict(item,**wrong),2)
        self.cli("_button",dict(item,action="luluctl_restore_v3"))
        self.assertFalse(recovery.process_owner_request(self.db,self.armed,self.cfg))
        self.apply.assert_not_called()

    def test_expired_and_resigned(self):
        item=self.offer()
        self.identity.return_value="org.example.different"
        self.cli("_button",item)
        self.identity.return_value=KEY
        self.db.execute("UPDATE owner_requests SET deadline=0")
        self.cli("_button",item)
        self.assertFalse(recovery.process_owner_request(self.db,self.armed,self.cfg))
        self.apply.assert_not_called()

    def test_no_warning_ack_no_apply(self):
        item=self.offer()
        self.api.chat_update.return_value={"ok":False}
        self.cli("_button",item)
        self.assertFalse(recovery.process_owner_request(self.db,self.armed,self.cfg))
        self.apply.assert_not_called()

    def test_changed_after_warning(self):
        item=self.offer()
        def changed(n):
            self.file.write_bytes(first_contact(self.now,type=3))
            self.tick(n)
        with patch("buttons.time.sleep",side_effect=changed):
            self.cli("_button",item)
        self.apply.assert_not_called()
        self.banner.assert_not_called()

    def test_unverified_or_manual_has_no_grant(self):
        self.file.write_bytes(first_contact(self.now,type=3))
        self.assertEqual(self.offer()["action"],"luluctl_keep_v2")
        for host in ("127.0.0.1","token.example.org","a.local","*.example.org","metrics.example.org"):
            with self.assertRaises(Problem):
                eligibility.endpoint(host+":443",grant=True)

    def test_matched_dns_and_nonstandard_port_are_owner_only(self):
        self.file.write_bytes(first_contact(self.now,endpointPort="8443"))
        self.event["eventMessage"]=(f"blocked {PATH} -> 192.0.2.2:8443 (rule: RULE: pid: all, path: {PATH}, "
           f"name: Example, endpoint addr: {HOST}, endpoint port: 8443, action: 0, type: 4, disabled: 0, "
           "creation: today, expiration: never)")
        self.assertEqual(self.offer()["action"],"luluctl_allow_v4")
        card=self.api.chat_postMessage.call_args.kwargs["text"]
        self.assertIn(HOST+":8443",card)
        self.assertNotIn("192.0.2.2",card)


    def prepare_retry(self):
        self.event["eventMessage"]=f"blocked {PATH} -> 192.0.2.2:443 (rule: (null))"
        item=self.offer()
        self.assertEqual(item["action"],"luluctl_keep_v2")
        retry=dict(self.event,machTimestamp=2,eventMessage=(
            f"blocked {PATH} -> 192.0.2.2:443 (rule: RULE: pid: all, path: {PATH}, "
            f"name: Example, endpoint addr: {HOST}, endpoint port: 443, action: 0, type: 4, disabled: 0, "
            "creation: today, expiration: never)"))
        self.db.execute("UPDATE incidents SET total=2")
        self.enterContext(patch("events.snapshot",return_value=snapshot(self.event,retry).encode()))
        self.enterContext(patch("discovery.on_device",return_value="developer"))
        self.analysis=self.enterContext(patch("buttons.analyze",return_value="저장소를 확인하는 연결일 수 있습니다."))
        return item

    def test_retry_offers_verified_endpoint_on_same_question(self):
        item=self.prepare_retry()
        self.cli("_recheck",dict(id=self.ident))
        self.cli("_recheck",dict(id=self.ident))
        self.api.chat_postMessage.assert_called_once()
        self.assertEqual(self.api.chat_update.call_count,2)
        update=self.api.chat_update.call_args.kwargs
        self.assertEqual(update["ts"],item["ts"])
        self.assertIn("저장소를 확인",update["text"])
        self.assertIn(HOST+":443",update["text"])
        button=update["blocks"][2]["elements"][0]
        self.assertEqual(button["action_id"],"luluctl_allow_v4")
        self.assertNotEqual(button["value"],item["key"])
        self.assertNotIn(button["value"],str(list(self.db.iterdump())))
        self.cli("_button",dict(item,action="luluctl_allow_v4"),2)
        self.assertEqual(self.db.execute("SELECT state FROM owner_requests").fetchone()[0],"allow_offered")
        self.apply.assert_not_called()

    def test_retry_rejects_unconfirmed_slack_update(self):
        self.prepare_retry()
        self.api.chat_update.return_value=dict(ok=True,channel=self.cfg["dm"],ts="999.999")
        self.cli("_recheck",dict(id=self.ident),2)
        self.assertIsNone(self.db.execute("SELECT * FROM owner_requests").fetchone())
        self.analysis.assert_not_called()
        self.apply.assert_not_called()

    def test_retry_never_overwrites_answer_or_wrong_owner(self):
        item=self.prepare_retry()
        with patch("buttons.client",return_value=(self.api,"someone_else")):
            self.cli("_recheck",dict(id=self.ident))
        self.api.chat_update.assert_not_called()
        self.cli("_button",item)
        self.cli("_recheck",dict(id=self.ident))
        self.api.chat_update.assert_called_once()
        self.assertIsNone(self.db.execute("SELECT * FROM owner_requests").fetchone())
        self.apply.assert_not_called()

    def test_retry_worker_checks_fresh_attempt_only_once(self):
        self.prepare_retry()
        seen={}
        def invoke(cmd,data,timeout):
            self.assertEqual(cmd[-1],"_recheck")
            self.cli("_recheck",json.loads(data))
            return "handled"
        with patch("triage.run",side_effect=invoke) as runner:
            buttons.check_retries(self.db,time.time(),seen)
            runner.assert_not_called()
            buttons.check_retries(self.db,self.now-1,seen)
            buttons.check_retries(self.db,self.now-1,seen)
            runner.assert_called_once()
        self.assertEqual(self.db.execute("SELECT state FROM owner_requests").fetchone()[0],"allow_offered")
        self.apply.assert_not_called()

    def test_simultaneous_owner_warning_cannot_queue_another(self):
        item=self.offer()
        # The first click has been claimed but its Slack acknowledgement is pending.
        self.db.execute("INSERT INTO buttons VALUES('other','second','owner','ts',?,'allow',0)",(time.time()+120,))
        self.db.execute("INSERT INTO owner_requests VALUES('second','proof',?,'allow_offered')",(time.time()+90,))
        self.cli("_button",item)
        self.assertIn("예약된 변경은 없습니다",self.api.chat_update.call_args.kwargs["text"])
        self.assertEqual(self.db.execute("SELECT state FROM owner_requests WHERE incident=?",(self.ident,)).fetchone()[0],"closed")
        self.assertFalse(recovery.process_owner_request(self.db,self.armed,self.cfg))
        self.apply.assert_not_called()
        self.banner.assert_not_called()

    def test_restart_guard_survives_reopen_and_never_schedules_click(self):
        item=self.offer()
        self.db.execute("UPDATE restart_guard SET resume=?",(time.time()+60,))
        with spool.connect(self.root,"desktop") as other:
            self.assertGreater(recovery.restart_wait(other,time.time()),50)
        self.cli("_button",item)
        updated=self.api.chat_update.call_args.kwargs
        self.assertIn("이후에 다시",updated["text"])
        self.assertEqual(updated["blocks"][2]["elements"][0]["value"],item["key"])
        self.assertIsNone(self.db.execute("SELECT decision FROM buttons").fetchone()[0])
        self.assertFalse(recovery.process_owner_request(self.db,self.armed,self.cfg))
        row=routing.lookup(self.db,self.ident)
        self.assertIsNone(recovery.owner_offer(self.db,row,self.cfg,grant=True,return_plan=True))
        plan=recovery.candidate(row,self.armed,time.time(),grant=True)
        self.db.execute("UPDATE routing SET state='requested'")
        self.db.execute("UPDATE buttons SET decision='allow'")
        self.db.execute("UPDATE owner_requests SET state='requested'")
        self.assertFalse(recovery.reserve(self.db,plan,self.ident,self.armed,time.time()))
        self.db.execute("UPDATE restart_guard SET resume=0")
        self.assertTrue(recovery.reserve(self.db,plan,self.ident,self.armed,time.time()))
        self.apply.assert_not_called()

    def test_analysis_cannot_overwrite_click_during_upgrade(self):
        self.prepare_retry()
        def claim(*_):
            control=self.api.chat_update.call_args.kwargs["blocks"][2]["elements"][0]
            self.cli("_button",dict(user="owner",dm=self.cfg["dm"],ts="123.456",
                                  action="luluctl_keep_v2",key=control["value"]))
            return "결정 후의 늦은 분석은 표시하지 않습니다."
        self.analysis.side_effect=claim
        self.cli("_recheck",dict(id=self.ident))
        self.assertIn("결정을 기억",self.api.chat_update.call_args.kwargs["text"])
        self.assertEqual(self.api.chat_update.call_count,2)
        self.apply.assert_not_called()

    def test_null_ip_requires_matching_retry_before_naming_dns(self):
        self.event["eventMessage"]=f"blocked {PATH} -> 192.0.2.2:443 (rule: (null))"
        row=routing.lookup(self.db,self.ident)
        self.assertIsNone(recovery.owner_offer(self.db,row,self.cfg,grant=True))
        retry=dict(self.event,machTimestamp=2,eventMessage=(
            f"blocked {PATH} -> 192.0.2.2:443 (rule: RULE: pid: all, path: {PATH}, "
            f"name: Example, endpoint addr: {HOST}, endpoint port: 443, action: 0, type: 4, disabled: 0, "
            "creation: today, expiration: never)"))
        with patch("events.snapshot",return_value=snapshot(self.event,retry).encode()):
            self.assertEqual(recovery.owner_offer(self.db,row,self.cfg,grant=True)[2],HOST+":443")
        for other in (dict(retry,processID=123),dict(retry,bootUUID="other"),
                      dict(retry,eventMessage=retry["eventMessage"].replace("192.0.2.2","192.0.2.5"))):
            with patch("events.snapshot",return_value=snapshot(self.event,other).encode()):
                self.assertIsNone(recovery.owner_offer(self.db,row,self.cfg,grant=True))
        conflict=dict(retry,machTimestamp=3,eventMessage=retry["eventMessage"].replace(HOST,"other.example.org"))
        with patch("events.snapshot",return_value=snapshot(self.event,retry,conflict).encode()):
            self.assertIsNone(recovery.owner_offer(self.db,row,self.cfg,grant=True))

    def test_owner_can_abort_before_grant_and_does_not_repeat(self):
        item=self.offer()
        def cancel(*args):
            self.db.execute("UPDATE repair_config SET armed=0")
            return "native"
        self.banner.side_effect=cancel
        with patch("buttons.time.sleep",side_effect=self.tick):
            self.cli("_button",item)
            self.cli("_button",item)
        self.apply.assert_not_called()
        self.assertEqual(self.db.execute("SELECT state FROM repairs").fetchone()[0],"cancelled")
        self.banner.assert_called_once()
        self.send.assert_not_called()

    def test_writer_untouched_when_native_warning_fails(self):
        self.banner.return_value=None
        with patch("buttons.time.sleep",side_effect=self.tick):
            self.cli("_button",self.offer())
        self.apply.assert_not_called()
        self.assertEqual(self.db.execute("SELECT state FROM repairs").fetchone()[0],"notice_failed")


    def test_instant_card_before_ai_then_same_card_analysis_and_click(self):
        self.db.execute("DELETE FROM routing")
        self.db.execute("DELETE FROM reviews")
        record=events.parse(snapshot(self.event),time.time())[0]
        triage.enqueue(self.db,self.ident,record)
        self.assertEqual(routing.lookup(self.db,self.ident)["state"],"ask")
        def invoke(mode,ident,report,key):
            self.cli(mode,dict(id=ident,key=key,report=report))
            return "handled" if mode=="_refresh" else "submitted"
        with patch("buttons.invoke",side_effect=invoke):
            self.assertTrue(triage.dispatch(self.db,self.cfg))
            row=routing.lookup(self.db,self.ident)
            self.assertEqual((row["state"],row["done"]),("question",0))
            card=self.api.chat_postMessage.call_args.kwargs
            control=card["blocks"][2]["elements"][0]
            self.assertEqual(control["action_id"],"luluctl_allow_v4")
            self.assertIn("검토 중",card["text"])
            self.assertNotIn("20초",card["text"])
            self.assertFalse(triage.dispatch(self.db,self.cfg))
            self.assertNotIn(control["value"],str(list(self.db.iterdump())))
            def evaluate(engine,data,incident=None):
                if incident:
                    self.assertIn("kind=editor",data)
                    self.assertNotIn(HOST,data)
                    self.assertNotIn(PATH,data)
                    triage._explanations[incident]="연결에 문제가 있는지 확인하세요."
                return "verify"
            with patch("triage.inspect_rules",return_value=(0,1)),patch("triage.evaluate",side_effect=evaluate), patch("discovery.on_device",return_value="editor"):
                triage.process(self.db,self.cfg,triage.take(self.db,self.cfg))
            buttons.refresh_ready(self.db)
            buttons.refresh_ready(self.db)
            self.api.chat_postMessage.assert_called_once()
            self.api.chat_update.assert_called_once()
            update=self.api.chat_update.call_args.kwargs
            self.assertIn("연결에 문제가",update["text"])
            self.assertIn("문서 편집 (Mac에서 추정)",update["text"])
            self.assertLess(update["text"].index("Hermes 분석"),update["text"].index("회 차단"))
            self.assertEqual(update["ts"],"123.456")
            self.assertEqual(update["blocks"][2]["elements"][0],control)
            self.assertEqual(routing.lookup(self.db,self.ident)["state"],"question")
            self.apply.assert_not_called()

    def test_late_analysis_never_overwrites_decision(self):
        item=self.offer()
        self.cli("_button",dict(item,action="luluctl_keep_v2"))
        self.cli("_refresh",dict(id=self.ident,key=item["key"],report="늦게 끝난 분석입니다."))
        self.api.chat_update.assert_called_once()
        self.assertIn("차단 유지",self.api.chat_update.call_args.kwargs["text"])

    def test_ready_before_observation_finishes(self):
        self.db.execute("INSERT INTO repairs VALUES('ref',?,0,'observing','pending')",(self.ident,))
        def ready():
            self.db.execute("UPDATE repairs SET state='allowed_observed'")
        with patch("buttons.time.sleep"),patch("studio.apply") as apply:
            notice=Mock(side_effect=ready)
            result,terminal=buttons.restore_result(self.db,self.ident,notice)
            self.assertTrue(terminal)
            self.assertEqual(result,recovery.RESULTS["allowed_observed"])
            notice.assert_called_once()
            apply.assert_not_called()

    def test_auto_candidate_keeps_review_gate(self):
        self.file.write_bytes(archive(self.now))
        permits=eligibility.baseline(eligibility.decode(self.file.read_bytes()))
        self.db.execute("UPDATE repair_config SET permits=?",(json.dumps(permits),))
        event=events.parse(snapshot(self.event),time.time())[0]
        self.assertTrue(recovery.possible_auto(self.db,event))
        self.db.execute("DELETE FROM routing")
        self.db.execute("DELETE FROM reviews")
        triage.enqueue(self.db,self.ident,event)
        self.assertEqual(routing.lookup(self.db,self.ident)["state"],"reviewing")
        self.assertFalse(triage.dispatch(self.db,self.cfg))
        self.api.chat_postMessage.assert_not_called()
        self.apply.assert_not_called()

    def test_halogen_owner_restore_without_conversational_agent(self):
        self.cfg["decision"]=dict(provider="halogen",host="127.0.0.1",port=8731,model="auto")
        self.db.execute("UPDATE reviews SET policy=?,hermes='off'", (triage.fingerprint(self.cfg),))
        self.file.write_bytes(archive(self.now))
        permits=eligibility.baseline(eligibility.decode(self.file.read_bytes()))
        self.db.execute("UPDATE repair_config SET permits=?",(json.dumps(permits),))
        self.armed=recovery.active(self.db)
        row=routing.lookup(self.db,self.ident)
        self.assertFalse(recovery.reviewed_restore(self.db,row,self.cfg))
        self.db.execute("INSERT INTO decisions VALUES(?,?,?,?,?,?)",
                        (self.ident,"unknown","decider-4b","failed","notify",self.now))
        self.assertFalse(recovery.reviewed_restore(self.db,row,self.cfg))
        self.db.execute("UPDATE decisions SET vote='observe'")
        self.assertTrue(recovery.reviewed_restore(self.db,row,self.cfg))
        self.assertFalse(recovery.reviewed_restore(self.db,row,dict(self.cfg,owner_details=False)))
        with patch.dict(buttons.notice.PUBLIC,{HOST:("Example","Example service")}):
            item=self.offer()
            self.assertEqual(item["action"],"luluctl_restore_v3")
            self.assertIn(HOST+":443",self.api.chat_postMessage.call_args.kwargs["text"])
            self.apply.side_effect=None
            self.apply.return_value=(222,EXT)
            with patch("buttons.time.sleep",side_effect=self.tick),patch("studio.confirmed",return_value=True):
                self.cli("_button",item)
                self.cli("_button",item)
            self.apply.assert_called_once()
            self.assertFalse(self.apply.call_args.args[0].grant)
            self.send.assert_not_called()

    def test_direct_restore_warns_once_without_countdown(self):
        self.file.write_bytes(archive(self.now))
        permits=eligibility.baseline(eligibility.decode(self.file.read_bytes()))
        self.db.execute("UPDATE repair_config SET permits=?",(json.dumps(permits),))
        self.armed=recovery.active(self.db)
        with patch.dict(buttons.notice.SERVICES,{HOST:"Example"}):
            item=self.offer()
            self.assertEqual(item["action"],"luluctl_restore_v3")
            self.apply.side_effect=None
            self.apply.return_value=(222,EXT)
            with patch("buttons.time.sleep",side_effect=self.tick) as delay,patch("studio.confirmed",return_value=True):
                self.cli("_button",item)
            self.assertNotIn(20,[call.args[0] for call in delay.call_args_list])
            self.apply.assert_called_once()
            self.send.assert_not_called()
            self.banner.assert_called_once()
            self.assertIn("재시작",self.api.chat_update.call_args_list[0].kwargs["text"])


REAL_APPLY=studio.apply
