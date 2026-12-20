import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock,patch

from test_cli import CLI,APP,block,snapshot
sys.path.insert(0,CLI)
import job_cards,buttons,events,notice,routing,spool,triage
sys.path.pop(0)


class Buttons(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(':memory:',isolation_level=None)
        self.addCleanup(self.db.close)
        self.db.row_factory=sqlite3.Row
        self.db.executescript(spool.SCHEMA)
        self.db.execute(triage.SCHEMA)
        self.db.execute(buttons.SCHEMA)
        routing.install(self.db)
        self.enterContext(patch.object(triage,"STATE",Path(self.enterContext(tempfile.TemporaryDirectory()))))
        self.cfg=triage.policy(True,"D123456789",True)
        self.enterContext(patch("triage.settings",return_value=self.cfg))
        self.api=Mock()
        self.api.chat_postMessage.return_value=dict(ok=True,channel=self.cfg["dm"],ts="123.456")
        self.api.chat_update.return_value=dict(ok=True)
        self.ident="b"*32
        now=time.time()
        self.db.execute("INSERT INTO incidents(id,app,first,last,total,status) VALUES(?,'app',?,?,3,'sending')",(self.ident,now,now))
        self.db.execute("INSERT INTO reviews(id,category,target,allows,blocks,done,policy) VALUES(?,'application','unverified',1,1,1,?)",(self.ident,triage.fingerprint(self.cfg)))
        self.db.execute("INSERT INTO routing VALUES(?,'scope','unverified','sending',?,?)",(self.ident,now,now+86400))
        self.enterContext(patch("notice.describe",return_value=buttons.sample()[1]))
        self.enterContext(patch("events.snapshot",return_value=b"fixture"))
        self.enterContext(patch("triage.inspect_rules",return_value=(1,2)))

    def send(self,test=False):
        buttons.post(self.db,self.cfg,"test" if test else self.ident,self.api,"owner","사용 중인 기능이 멈췄는지 확인하세요.")
        if not test: self.db.execute("UPDATE routing SET state='question'")
        card=self.api.chat_postMessage.call_args.kwargs
        control=card["blocks"][2]["elements"][0]
        self.assertIn("연결 분석",card["text"])
        self.assertNotIn("24시간",json.dumps(card,ensure_ascii=False))
        return dict(user="owner",dm=self.cfg["dm"],ts="123.456",action=control["action_id"],key=control["value"])

    def click(self,item):
        buttons.respond(self.db,self.cfg,item,self.api,"owner")

    def test_analysis_then_owner_action_exactly_once(self):
        item=self.send()
        for wrong in (dict(dm="C123"),dict(user="other"),dict(ts="456.123"),dict(key="c"*32),dict(action="allow")):
            with self.assertRaises(triage.Problem):
                self.click(dict(item,**wrong))
        self.api.chat_update.assert_not_called()
        self.click(item)
        self.click(item)
        self.api.chat_update.assert_called_once()
        self.assertIn("차단 유지 결정을 기억",self.api.chat_update.call_args.kwargs["text"])
        self.assertEqual(self.api.chat_update.call_args.kwargs["ts"],"123.456")
        self.assertEqual(self.db.execute('SELECT state FROM routing').fetchone()[0],"keep")

    def test_mac_and_analysis_leave_choices_open(self):
        item=self.send()
        with patch("buttons.show_on_mac",return_value=True),patch("buttons.analyze",return_value="확인 필요"):
            for verb in ("luluctl_mac_v3","luluctl_investigate_v2"):
                self.click(dict(item,action=verb))
                self.assertEqual(self.api.chat_update.call_args.kwargs["blocks"][2]["type"],"actions")
                self.assertEqual(routing.lookup(self.db,self.ident)["state"],"question")
        self.click(dict(item,action="luluctl_dismiss_v3"))
        self.assertEqual(routing.lookup(self.db,self.ident)["state"],"dismiss")
        self.assertFalse(self.db.execute("SELECT * FROM remembered").fetchall())

    def test_no_offer_no_restore_and_expired_request(self):
        item=self.send()
        self.click(dict(item,action="luluctl_restore_v3"))
        self.assertEqual(routing.lookup(self.db,self.ident)["state"],"question")
        self.db.execute("INSERT INTO owner_requests VALUES(?, 'fake',0,'offered')",(self.ident,))
        self.click(dict(item,action="luluctl_restore_v3"))
        self.assertEqual(routing.lookup(self.db,self.ident)["state"],"question")
        self.assertEqual(self.db.execute("SELECT state FROM owner_requests").fetchone()[0],"offered")
        self.click(item)
        self.assertEqual(routing.lookup(self.db,self.ident)["state"],"keep")

    def test_unknown_review_engine_cannot_launch_external_program(self):
        with patch("triage.run") as model,self.assertRaises(triage.Problem):
            triage.evaluate("other","untrusted")
        model.assert_not_called()

    def test_persistent_keep_and_synthetic_separation(self):
        item=self.send(test=True)
        self.click(dict(item,action="luluctl_keep_v2"))
        self.assertFalse(self.db.execute("SELECT * FROM remembered").fetchall())
        item=self.send()
        self.click(dict(item,action="luluctl_keep_v2"))
        self.db.execute("DELETE FROM incidents")
        routing.expire(self.db)
        self.assertEqual(self.db.execute("SELECT scope FROM remembered").fetchone()[0],"scope")

    def test_expired_button_and_bad_report(self):
        self.db.execute("UPDATE routing SET answer_deadline=0")
        self.click(self.send())
        self.assertIn("종료",self.api.chat_update.call_args.kwargs["text"])
        with patch("triage.run",return_value="report=<@here> https://example.org"):
            self.assertIsNone(buttons.analyze(*buttons.sample()))

    def test_domain_and_path_privacy(self):
        for peer in ("127.0.0.1:443","private.company.local:80","secret.example.com:443","192.168.1.2:443"):
            self.assertNotIn(peer.split(":")[0],notice.destination(peer,None,False))
        self.assertIsNone(notice.app_title(APP,False))
        self.assertIn("Firebase",notice.destination("firebaselogging-pa.googleapis.com:443",None,False))

    def test_alias_requires_matching_signed_bundle(self):
        path="/Applications/Sample.app"
        rule=dict(isEndpointAddrRegex=0,uuid="x",type=3,key="com.example.sample",action=0,
                  path="com.example.sample",endpointAddr="firebase-settings.crashlytics.com",endpointPort="443")
        allow=dict(rule,action=1,path=path,endpointAddr="*",endpointPort="*",uuid="y")
        raw=block(path=path)
        raw["eventMessage"]=(f"blocked {path} -> 192.0.2.2:443 (rule: RULE: pid: all, path: com.example.sample, "
            "name: Sample, endpoint addr: firebase-settings.crashlytics.com, endpoint port: 443, "
            "action: 0, type: 3, disabled: 0, creation: yesterday, expiration: never)")
        rows=events.parse(snapshot(raw),time.time())
        with patch.object(Path,"read_bytes",return_value=b"fixture"),patch("eligibility.decode",return_value=[rule,allow]),patch("routing.signed_bundle",return_value=True) as verify:
            self.assertTrue(routing.confirm_manual(rows)[0].manual)
            verify.assert_called_once_with(path,rule["key"])
            verify.return_value=False
            self.assertFalse(routing.confirm_manual(rows)[0].manual)
            allow["key"]="com.other"
            verify.return_value=True
            self.assertFalse(routing.confirm_manual(rows)[0].manual)

    def test_offer_displays_restart_and_only_available_actions(self):
        row,info=buttons.sample()
        result=buttons.card(row,info,"a"*32,report="기능 장애 가능성이 있습니다.",offer=("proof",time.time()+45))
        self.assertIn("재시작",result["text"])
        self.assertIn("기능 장애",result["text"])
        ids=[b["action_id"] for b in result["blocks"][2]["elements"]]
        self.assertEqual(ids,["luluctl_restore_v3","luluctl_keep_v2","luluctl_dismiss_v3"])

    def test_stream_is_only_a_wakeup_with_bounded_failure(self):
        source=block()
        source.pop("bootUUID")
        header=b"Filtering the log data using a predicate\n"
        def run(lines):
            process=Mock()
            process.stdout=lines
            with patch("threading.Thread") as thread,patch("events.subprocess.Popen") as open_log, \
                    patch("common.emit") as report,patch("events.time.sleep"):
                open_log.return_value.__enter__.return_value=process
                signal=events.wakeup()
                thread.call_args.kwargs["target"]()
                self.assertEqual(open_log.call_count,3)
                self.assertEqual(report.call_count,3)
                self.assertNotIn(APP,str(report.call_args_list))
                self.assertEqual(open_log.call_args.args[0][:2],["/usr/bin/log","stream"])
                return signal.is_set()
        self.assertTrue(run([header,json.dumps(source).encode()]))
        self.assertFalse(run([header,b"broken"]))
        self.assertFalse(run([json.dumps(dict(source,subsystem="other")).encode()]))

    def test_same_job_two_sites_edit_once_and_keep_independently(self):
        self.cfg.update(decision=dict(provider="example",model="auto"))
        cfg=self.cfg
        ts="123.456"
        self.api.chat_update.return_value=dict(ok=True,channel=cfg["dm"],ts=ts)
        self.db.execute("DELETE FROM routing")
        self.db.execute("DELETE FROM reviews")
        self.db.execute("DELETE FROM incidents")
        def describe(row,**kwargs):
            site="one.example.org" if row["id"]==self.ident else "two.example.org"
            return dict(buttons.sample()[1],targets=[("`"+site+":443`",1)])
        self.enterContext(patch("notice.describe",side_effect=describe))
        self.enterContext(patch("buttons.preview",side_effect=lambda db,cfg,row:(describe(row),None)))
        ids=[self.ident,"c"*32]
        for n,ident in enumerate(ids):
            now=time.time()
            self.db.execute("INSERT INTO incidents VALUES(?,'app',?,?,1,'sending',0,0,0)",(ident,now,now))
            self.db.execute("INSERT INTO reviews(id,category,target,done,policy) VALUES(?,'runtime','other',1,?)",
                            (ident,triage.fingerprint(cfg)))
            self.db.execute("INSERT INTO routing VALUES(?,?,'other','sending',?,?)",(ident,"scope"+str(n),now,now+300))
            self.db.execute("INSERT INTO agent_flows VALUES(?,?,'job')",(ident,ident))
            buttons.post(self.db,cfg,ident,self.api,"owner")
        self.api.chat_postMessage.assert_called_once()
        self.api.chat_update.assert_called_once()
        card=self.api.chat_update.call_args.kwargs
        self.assertEqual(card["ts"],ts)
        self.assertIn("one.example.org",card["text"])
        self.assertIn("two.example.org",card["text"])
        controls=[b["elements"][0] for b in card["blocks"] if b["type"]=="actions"]
        self.assertEqual(len(controls),2)
        self.assertNotEqual(controls[0]["value"],controls[1]["value"])
        self.click(dict(dm=cfg["dm"],user="owner",action=controls[1]["action_id"],key=controls[1]["value"],ts=ts))
        self.assertEqual(routing.lookup(self.db,ids[0])["state"],"question")
        self.assertEqual(routing.lookup(self.db,ids[1])["state"],"keep")
        self.assertEqual(len([b for b in self.api.chat_update.call_args.kwargs["blocks"] if b["type"]=="actions"]),1)
        self.assertFalse(self.db.execute("SELECT 1 FROM owner_requests").fetchone())

    def test_unlisted_public_service_needs_a_named_deny_and_public_peer(self):
        host="manuals.example.org"
        rule=events.RULE.fullmatch(f"RULE: pid: all, path: /app, name: App, endpoint addr: {host}, "
                 "endpoint port: 443, action: 0, type: 4, disabled: 0, creation: now, expiration: never")
        self.assertIn(host,notice.destination("8.8.8.8:443",rule,False))
        for peer in ("10.0.0.2:443",host+":443","8.8.8.8:53"):
            self.assertNotIn(host,notice.destination(peer,rule,False))
