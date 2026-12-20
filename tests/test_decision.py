import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from test_cli import APP, CLI, block, snapshot
sys.path.insert(0,CLI)
import slack_route, buttons, check, decision, events, notice, recovery, routing, spool, triage
from common import Problem
sys.path.pop(0)


def entry(tick=1,host="firebaselogging-pa.googleapis.com",peer="192.0.2.1",kind=4,path=APP,source=None):
    row=block(tick,path=path)
    rule=(f"RULE: pid: all, path: {source or path}, name: Widget, endpoint addr: {host}, "
          f"endpoint port: 443, action: 0, type: {kind}, disabled: 0, creation: yesterday, expiration: never")
    row["eventMessage"]=f"blocked {path} -> {peer}:443 (rule: {rule if kind else '(null)'})"
    return row


class Decision(unittest.TestCase):
    def setUp(self):
        self.home=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.folder=self.home/"Library/Application Support/luluctl"
        self.folder.parent.mkdir(parents=True)
        self.enterContext(patch.object(triage,"STATE",self.folder))
        self.db=self.enterContext(spool.connect(self.folder,"desktop","unified-log"))
        self.db.execute(triage.SCHEMA)
        self.db.executescript(recovery.TABLES)
        routing.install(self.db)
        self.model=dict(provider="halogen",host="127.0.0.1",port=8731,model="auto")
        self.cfg=dict(triage.policy(True,"D123456789",True),decision=self.model)
        self.enterContext(patch("triage.settings",return_value=self.cfg))
        self.enterContext(patch("triage.inspect_rules",return_value=(0,1)))
        self.enterContext(patch("decision.profile",return_value=("chat","verified")))
        self.agent=self.enterContext(patch("triage.evaluate",side_effect=AssertionError("unexpected model")))
        self.enterContext(patch("slack_route.available",return_value=True))
        self.send=self.enterContext(patch("buttons.send",return_value="sent"))
        self.enterContext(patch("studio.apply",side_effect=AssertionError("writer reached")))

    def add(self,*rows):
        now=time.time()
        alerts,_=spool.ingest(self.db,events.parse(snapshot(*rows),now),now,now,triage.enqueue,routing.group)
        return list(alerts)

    def run_vote(self,vote):
        with patch("decision.decide",return_value=("decider-4b",vote)):
            triage.process(self.db,self.cfg,triage.take(self.db,self.cfg))

    def web(self,tick,host="news.example.org",path="/opt/Python.framework/Versions/3.14/Resources/Python.app",peer="8.8.8.8"):
        return entry(tick,host,peer,4 if host else 0,path)

    def web_mode(self):
        self.enterContext(patch("decision.profile",return_value=("other","adhoc")))
        self.enterContext(patch("history_scope.incident",return_value=None))
        self.enterContext(patch("notice.describe",return_value={}))
        self.enterContext(patch("service_policy.assess",return_value=None))

    def test_runtime_web_burst_local_only_and_exact_retries(self):
        self.web_mode()
        items=[self.web(1,None)]
        for i in range(8):
            items.extend(self.web(10*i+j+2,f"news{i}.example.org") for j in range(3))
            if i<6:
                items.append(self.web(10*i+5,None))
        ids=self.add(*items)
        self.assertEqual(len(ids),9)
        for i in range(len(ids)):
            self.run_vote("observe" if i in (0,8) else "notify")
        self.assertEqual(self.add(*(self.web(100+i,"news7.example.org") for i in range(4))),[])
        routing.expire(self.db)
        self.assertFalse(triage.dispatch(self.db,self.cfg))
        self.assertEqual(tuple(self.db.execute("""SELECT count(*),sum(total) FROM incidents JOIN decisions USING(id)
            JOIN reviews USING(id) WHERE outcome='web_batch' AND status='quiet' AND dm='quiet'""").fetchone()),(9,35))
        self.assertEqual(self.db.execute("SELECT count(*) FROM remembered").fetchone()[0],0)
        self.assertFalse(spool.claim(self.db))
        self.send.assert_not_called()
        self.db.execute("UPDATE incidents SET first=first-21")
        self.assertEqual(len(self.add(self.web(300,"news7.example.org"))),1)

    def test_runtime_split_scan_and_unrelated_login(self):
        self.web_mode()
        first,=self.add(self.web(1))
        self.run_vote("notify")
        self.assertFalse(triage.dispatch(self.db,self.cfg))
        self.add(self.web(2),self.web(3,"a.example.org"),self.web(4,"b.example.org"))
        routing.expire(self.db)
        self.assertEqual(routing.lookup(self.db,first)["state"],"quiet")
        self.run_vote("notify")
        self.run_vote("notify")
        login,=self.add(self.web(5,"login.example.org"))
        self.run_vote("notify")
        self.assertTrue(triage.dispatch(self.db,self.cfg))
        self.assertEqual(routing.lookup(self.db,login)["state"],"question")
        self.send.assert_called_once()

    def test_runtime_same_site_other_app_and_late_observation(self):
        self.web_mode()
        first,*_=self.add(self.web(1),self.web(2,peer="8.8.4.4"),self.web(3,"a.example.org"),
                         self.web(4,"b.example.org",path="/opt/node"))
        self.run_vote("observe")
        with patch("time.time",return_value=time.time()+6):
            routing.expire(self.db)
            self.assertTrue(triage.dispatch(self.db,self.cfg))
        self.assertEqual(routing.lookup(self.db,first)["state"],"question")

    def test_runtime_card_explains_shared_scope_without_reply_request(self):
        row,info=buttons.sample()
        info.update(app="Python",signals={"unknown"},verified=False,context={"signature":"adhoc"})
        text=buttons.card(row,info,"b"*32)["text"]
        self.assertIn("스크립트",text)
        self.assertIn("Slack에서 허용할 수 없습니다",text)
        self.assertNotIn("답장",text)
        self.assertNotIn("필수 연결",text)

    def test_no_site_splitting_without_model_or_with_explicit_ask(self):
        items=events.parse(snapshot(self.web(1),self.web(2,"docs.example.org")),time.time())
        self.assertTrue(all(e.web_site for e in routing.prepare(items,self.cfg)))
        for cfg in ({},dict(self.cfg,policy={"unknown":"ask"})):
            self.assertTrue(all(e.web_site is None for e in routing.prepare(items,cfg)))

    def test_runtime_web_exclusions(self):
        for item in (self.web(1,"api.example.org"),self.web(2,"files.pythonhosted.org"),
                     self.web(3,"dashboard.local"),self.web(4,peer="192.168.0.1"),
                     self.web(5,path="/opt/Editor.app/Contents/MacOS/node"),entry(6,kind=3,path="/opt/node")):
            self.assertIsNone(events.parse(snapshot(item),time.time())[0].web_site)
        self.web_mode()
        self.add(*(self.web(i,f"news{i}.example.org") for i in range(4)))
        with patch("decision.profile",return_value=("other","verified")):
            self.run_vote("notify")
        with patch("history_scope.incident",return_value={"state":"changed"}):
            self.run_vote("notify")
        with patch("byok.fallback",return_value=("none","failed")):
            self.run_vote("failed")
        with patch("decision.profile",return_value=("other","unknown")):
            self.run_vote("notify")
        import preferences
        self.cfg["policy"]=dict(preferences.DEFAULTS,unknown="ask")
        self.add(self.web(6,"other.example.org"))
        self.run_vote("observe")
        self.assertEqual(self.db.execute("SELECT count(*) FROM routing WHERE state='ask'").fetchone()[0],5)

    def test_model_decides_before_dm_and_cannot_silence_functional_or_mixed(self):
        ident,=self.add(entry(),entry(2,"api.github.com"))
        self.assertFalse(triage.dispatch(self.db,self.cfg))
        self.run_vote("record")
        self.assertTrue(triage.dispatch(self.db,self.cfg))
        self.send.assert_called_once()
        self.assertEqual(routing.lookup(self.db,ident)["apple"],"off")
        self.assertEqual(tuple(self.db.execute("SELECT signal,outcome FROM decisions").fetchone()),("mixed","notify"))
        self.agent.assert_not_called()

    def test_optional_only_is_recorded_but_login_is_separate(self):
        ident,=self.add(entry())
        self.run_vote("record")
        self.assertFalse(triage.dispatch(self.db,self.cfg))
        self.assertEqual(routing.lookup(self.db,ident)["state"],"quiet")
        self.assertEqual(self.add(entry(2,peer="192.0.2.2")),[])
        other,=self.add(entry(3,"login.example.org"))
        self.run_vote("notify")
        self.assertTrue(triage.dispatch(self.db,self.cfg))
        self.assertEqual(routing.lookup(self.db,other)["state"],"question")

    def test_observe_ends_on_repeat_or_deadline(self):
        ident,=self.add(entry(kind=0))
        self.run_vote("observe")
        self.assertFalse(triage.dispatch(self.db,self.cfg))
        self.assertEqual(self.add(entry(2,kind=0)),[])
        self.assertTrue(triage.dispatch(self.db,self.cfg))
        other,=self.add(entry(3,kind=0,path="/other"))
        self.run_vote("observe")
        self.db.execute("UPDATE routing SET changed=changed-12 WHERE id=?",(other,))
        routing.expire(self.db)
        self.assertTrue(triage.dispatch(self.db,self.cfg))
        self.assertEqual(self.send.call_count,2)

    def test_dns_and_web_need_distinct_questions_but_retries_stay_grouped(self):
        def lookup(tick):
            e=entry(tick,"api.example.org")
            e["eventMessage"]=e["eventMessage"].replace(":443 ",":53 ").replace("port: 443","port: 53")
            return e
        dns,=self.add(lookup(1))
        self.run_vote("notify")
        self.assertTrue(triage.dispatch(self.db,self.cfg))
        web,=self.add(entry(2,"api.example.org"),lookup(3),entry(4,"api.example.org"))
        self.run_vote("notify")
        self.assertTrue(triage.dispatch(self.db,self.cfg))
        self.assertEqual(self.send.call_count,2)
        for ident,signal in ((dns,"dns"),(web,"functional")):
            self.assertEqual(routing.lookup(self.db,ident)["total"],2)
            self.assertEqual(self.db.execute("SELECT signal FROM decisions WHERE id=?",(ident,)).fetchone()[0],signal)

    def test_folder_changes_cannot_be_silenced_or_auto_restored(self):
        with patch("recovery.possible_auto",return_value=True):
            ident,=self.add(entry(host="api.example.org"))
        with patch("history_scope.incident",return_value={"state":"changed"}):
            self.run_vote("notify")
        self.assertEqual(routing.lookup(self.db,ident)["state"],"ask")
        self.agent.assert_not_called()
        other,=self.add(entry(2,path="/other"))
        with patch("history_scope.incident",return_value={"state":"new"}):
            self.run_vote("record")
        self.assertEqual(routing.lookup(self.db,other)["state"],"ask")

    def test_known_service_uses_reviewed_category_and_skips_delay(self):
        ident,=self.add(entry(kind=0))
        with patch("history_scope.incident",return_value=dict(state="known",role="storage",basis="traffic")), \
                patch("decision.decide",return_value=("decider-4b","observe")) as model:
            triage.process(self.db,self.cfg,triage.take(self.db,self.cfg))
        self.assertEqual(model.call_args.args[3],"storage")
        self.assertEqual(routing.lookup(self.db,ident)["state"],"ask")
        self.agent.assert_not_called()

    def test_prior_permission_does_not_turn_unknown_traffic_into_functional(self):
        with patch("recovery.possible_auto",return_value=True):
            ident,=self.add(entry(host="service.example.org"))
        self.agent.side_effect=None
        self.agent.return_value="verify"
        self.run_vote("notify")
        self.assertEqual(routing.lookup(self.db,ident)["state"],"ask")
        self.assertEqual(self.db.execute("SELECT signal FROM decisions").fetchone()[0],"unknown")
        self.agent.assert_called_once()

    def test_failure_still_delivers_and_never_recovers(self):
        self.add(entry())
        self.run_vote("failed")
        self.assertTrue(triage.dispatch(self.db,self.cfg))
        self.assertFalse(triage.dispatch(self.db,self.cfg))
        self.send.assert_called_once()
        self.agent.assert_not_called()

    def test_exact_rule_survives_ip_rotation_and_old_choice(self):
        parse=lambda x:events.parse(snapshot(x),time.time())[0]
        old=parse(entry())
        self.db.execute("INSERT INTO remembered VALUES(?,'abc',1)",(old.legacy_scope,))
        self.assertEqual(routing.lane(self.db,old),"muted")
        self.assertEqual(routing.lane(self.db,parse(entry(2,peer="192.0.2.4"))),"muted")
        for different in (entry(host="api.example.org"),entry(kind=3),entry(kind=0),entry(path="/other")):
            self.assertNotEqual(routing.lane(self.db,parse(different)),"muted")

    def test_transient_wrapper_needs_exact_archived_executable(self):
        path="/var/folders/a/Wrapper/Game.app"
        source="/private/var/folders/b/Wrapper/Game.app/Game"
        ref=events.rule_ref(source,"firebaselogging-pa.googleapis.com","443")
        for src,expected in ((source,True),(source+"2",False),(source.replace("Game","Game2"),False)):
            row=entry(path=path,source=src,kind=3)
            with patch("routing.confirmed_denies",return_value={ref}):
                self.assertEqual(routing.confirm_manual(events.parse(snapshot(row),time.time()))[0].manual,expected)

    def test_verified_recheck_requires_complete_current_burst(self):
        ident,=self.add(entry())
        self.db.execute("UPDATE routing SET state='sending'")
        row=routing.lookup(self.db,ident)
        info=dict(manual_complete=True,coverage=1)
        self.assertFalse(routing.quiet_confirmed(self.db,row,dict(info,coverage=0)))
        self.add(entry(2,"login.example.org"))
        self.assertFalse(routing.quiet_confirmed(self.db,row,info))

    def test_locked_card_does_not_promise_retry_or_guess(self):
        row,info=buttons.sample()
        info.update(locked=True,services=["raw.githubusercontent.com"])
        card=buttons.card(row,info,"a"*32,report="정체가 확인되지 않은 보조 프로그램입니다.")
        self.assertIn("허용 일시 중지",card["text"])
        self.assertIn("저장소",card["text"])
        self.assertNotIn("정체가",card["text"])
        self.assertNotIn("luluctl_allow",str(card))

    def test_cli_model_config_and_validation(self):
        def cli(*args):
            return subprocess.run([CLI,"model",*args],capture_output=True,text=True,timeout=6,
                                  env=dict(os.environ,HOME=str(self.home),LULUCTL_MODEL_KEY="PRIVATE_TEST"))
        self.assertEqual(cli("configure","--host","8.8.8.8").returncode,2)
        result=cli("configure","--host","127.0.0.1","--model","d3-lite")
        self.assertEqual(result.returncode,0)
        self.assertEqual(json.loads(cli("status").stdout)["model"],"d3-lite")
        file=self.folder/"model.json"
        self.assertEqual(file.stat().st_mode & 0o777,0o600)
        self.assertNotIn("PRIVATE_TEST",file.read_text())
        self.assertFalse(json.loads(cli("off").stdout)["enabled"])

    def test_inventory_identity_and_closed_input(self):
        inventory={"data":[{"id":"d3-lite"}]}
        result={"model":"d3-lite","choices":[{"message":{"content":'{"choice":"notify"}'}}]}
        with patch("decision.request",side_effect=[inventory,result]) as request:
            self.assertEqual(decision.infer(self.model,"functional",True),("d3-lite","notify"))
            self.assertNotIn("example.org",str(request.call_args))
        with patch("decision.request",side_effect=[inventory,dict(result,model="wrong")]), self.assertRaises(Problem):
            decision.infer(self.model,"numeric",False)
        with patch("decision.request",side_effect=AssertionError),self.assertRaises(Problem):
            decision.infer(self.model,"untrusted.example.org",False)

    def test_unknown_signature_and_unproven_metrics_stay_visible(self):
        self.assertEqual(decision.outcome("diagnostic","record",True,"unknown"),"notify")
        self.assertEqual(decision.outcome("suspected","record",True,"verified"),"notify")
        self.assertEqual(decision.outcome("mixed","record",True,"verified"),"notify")
        self.assertEqual(decision.outcome("functional","record",True,"verified"),"notify")

    def test_reverse_lookup_matches_app_and_helper_not_substrings(self):
        path="/Applications/Sample Studio.app/Contents/MacOS/Helper"
        raw=snapshot(entry(path=path,host="apis.roblox.com"),entry(2,path="/Applications/Other.app"))
        rule=dict(path=path,endpointAddr="apis.roblox.com",endpointPort="443",uuid="one",
                  action=1,isEndpointAddrRegex=0)
        for name in ("SampleStudio","Sample Studio","Helper"):
            result=check.report(name,1,raw,[rule])
            self.assertEqual(result["blocks"],1)
            self.assertEqual(result["exact_rules"],{"allow":1})
            self.assertEqual(result["signals"],{"functional":1})
            self.assertNotIn(path,str(result))
            self.assertNotIn("192.0.2",str(result))
        self.assertEqual(check.report("Studio",1,raw,[])["blocks"],0)
        with self.assertRaises(Problem):
            check.report("Helper",1,b"not-json",[])

    def test_approved_recovery_gate_requires_both_votes(self):
        with patch("recovery.possible_auto",return_value=True):
            ident,=self.add(entry(host="api.example.org"))
        self.agent.side_effect=None
        self.agent.return_value="verify"
        self.run_vote("notify")
        self.assertEqual(routing.lookup(self.db,ident)["state"],"candidate")
        self.assertEqual([a.args[0] for a in self.agent.call_args_list],["apple"])
        self.assertFalse(triage.dispatch(self.db,self.cfg))
        self.send.assert_not_called()

    def test_previously_failed_endpoint_stays_reserved_after_review(self):
        self.db.execute("INSERT INTO repairs VALUES ('abc','old',0,'failed_reviewed','sent')")
        from types import SimpleNamespace
        plan=SimpleNamespace(ref="abc",grant=True)
        self.assertFalse(recovery.reserve(self.db,plan,"new",None,time.time()))

    def test_helper_timeout_stops_after_one_attempt_and_drops_private_output(self):
        cfg=self.model
        self.enterContext(patch("sys.argv",["cli.pyz"]))
        slow=subprocess.TimeoutExpired(["fake"],5,output=b"PRIVATE_TEST\nstage credentials\n")
        trace={}
        with patch("decision.subprocess.run",side_effect=slow) as run:
            self.assertEqual(decision.decide(cfg,"package",False,"runtime","verified",trace=trace),
                             ("unavailable","failed"))
        self.assertEqual(run.call_count,1)
        self.assertEqual(trace["issues"],"credentials/model_timeout")
        self.assertNotIn("PRIVATE_TEST",str(trace))
        self.assertEqual(json.loads(run.call_args.kwargs["input"]),["package",False,"runtime","verified"])

    def test_auth_failure_does_not_retry_or_log_raw_errors(self):
        cfg=self.model
        self.enterContext(patch("sys.argv",["cli.pyz"]))
        r=subprocess.CompletedProcess([],2,b"stage inventory\nfailure model_auth\n")
        trace={}
        with patch("decision.subprocess.run",return_value=r) as run:
            self.assertEqual(decision.decide(cfg,"functional",True,trace=trace),("unavailable","failed"))
        self.assertEqual(run.call_count,1)
        self.assertEqual(trace["issues"],"inventory/model_auth")
        self.assertEqual(decision.error_code(Problem("secret")), "model_internal")

    def test_two_failures_store_stages_and_send_only_once(self):
        ident,=self.add(entry(host="api.example.org"))
        with patch("decision.request",side_effect=TimeoutError("private")) as run, patch("decision.on_device",return_value="failed") as local:
            triage.process(self.db,self.cfg,triage.take(self.db,self.cfg))
        self.assertEqual(run.call_count,1)
        r=self.db.execute("SELECT * FROM model_calls WHERE id=?",(ident,)).fetchone()
        self.assertEqual(r["attempts"],1)
        local.assert_called_once()
        self.assertEqual(r["issues"],"inventory/model_timeout,local/unavailable")
        self.assertTrue(triage.dispatch(self.db,self.cfg))
        self.assertFalse(triage.dispatch(self.db,self.cfg))
        self.send.assert_called_once()
        self.agent.assert_not_called()

    def test_numeric_registry_hint_stays_out_of_rule_selection(self):
        path=str(Path.home()/".local/bin/node")
        e=entry(kind=0,path=path,peer="1.1.1.1")
        ident,=self.add(e)
        row=routing.lookup(self.db,ident)
        rule=dict(path=path,action=0,type=4,endpointAddr="registry.npmjs.org",endpointPort="443",
                  uuid="a",isEndpointAddrRegex=0,creation={"NS.time":row["first"]-978307200})
        with patch("events.snapshot",return_value=snapshot(e)),patch("eligibility.decode",return_value=[rule]), \
                patch("review.ARCHIVE",self.home/"fake"),patch("decision.decide",return_value=("decider-4b","observe")) as model:
            (self.home/"fake").write_bytes(b"fixture")
            triage.process(self.db,self.cfg,triage.take(self.db,self.cfg))
            info=notice.describe(row)
        self.assertEqual(model.call_args.args[1],"package")
        self.assertNotIn("npm",str(model.call_args))
        self.assertEqual(routing.lookup(self.db,ident)["state"],"ask")
        self.assertEqual(self.db.execute("select signal from decisions").fetchone()[0],"numeric")
        self.assertEqual(info["services"],[])
        card=buttons.card(row,info,"a"*32)
        self.assertIn("Node.js",card["text"])
        self.assertIn("npm 패키지",card["text"])
        self.assertNotIn(path,card["text"])
        self.assertNotIn("luluctl_allow",str(card))
        self.agent.assert_not_called()
        for rules in [[rule,dict(rule,endpointAddr="example.org")],[dict(rule,path="/other")],
                      [dict(rule,type=3)],[dict(rule,endpointPort="53")],[dict(rule,isDisabled=1)]]:
            self.assertIsNone(notice.package_hint(path,"1.1.1.1:443","(null)",row["first"],rules))
        self.assertIsNone(notice.package_hint(path,"1.1.1.1:443","(null)",row["first"]+2,[rule]))
        self.assertIsNone(notice.package_hint(path,"127.0.0.1:443","(null)",row["first"],[rule]))

    def test_one_halogen_inference_then_local_even_with_smaller_models_loaded(self):
        inventory={"data":[{"id":"decider-4b"},{"id":"decider-0.8b"}]}
        ident,=self.add(entry(host="api.example.org"))
        with patch("decision.request",side_effect=[inventory,TimeoutError()]) as run, \
                patch("decision.on_device",return_value="notify") as local:
            triage.process(self.db,self.cfg,triage.take(self.db,self.cfg))
        self.assertEqual(run.call_count,2)
        self.assertEqual([c.args[3] for c in run.call_args_list],["models","chat/completions"])
        self.assertEqual(run.call_args.args[-1]["model"],"decider-4b")
        local.assert_called_once()
        row=self.db.execute("select * from decisions join model_calls using(id) where id=?",(ident,)).fetchone()
        self.assertEqual((row["model"],row["attempts"],row["issues"]),("apple-local",1,"inference/model_timeout"))

    def test_local_vote_never_supplies_two_reviews_or_authorizes_recovery(self):
        with patch("recovery.possible_auto",return_value=True):
            ident,=self.add(entry(host="api.example.org"))
        with patch("decision.request",side_effect=Problem("model_auth")), \
                patch("decision.on_device",return_value="notify") as local:
            triage.process(self.db,self.cfg,triage.take(self.db,self.cfg))
        local.assert_called_once()
        row=routing.lookup(self.db,ident)
        self.assertEqual((row["apple"],row["state"]),("off","ask"))
        self.assertEqual(self.db.execute("select model from decisions").fetchone()[0],"apple-local")
        self.assertFalse(recovery.reviewed_restore(self.db,row,self.cfg))
        self.agent.assert_not_called()

    def test_local_disabled_does_not_contact_apple(self):
        self.cfg["apple"]=False
        self.add(entry(host="api.example.org"))
        with patch("decision.request",side_effect=Problem("model_auth")), \
                patch("decision.on_device",side_effect=AssertionError):
            triage.process(self.db,self.cfg,triage.take(self.db,self.cfg))
        self.assertEqual(self.db.execute("select vote from decisions").fetchone()[0],"failed")

    def test_on_device_boundary_rejects_names_and_invalid_votes(self):
        with patch("triage.run",side_effect=AssertionError):
            self.assertEqual(decision.on_device("package",False,"private_path","verified"),"failed")
        with patch.object(Path,"is_file",return_value=True),patch("triage.run",return_value="allow"):
            self.assertEqual(decision.on_device("package",False,"runtime","verified"),"failed")

    def test_approved_service_resolved_before_review_no_model_no_alert(self):
        import standing
        node,host="/Applications/Widget.app","api.example.org"
        e=entry(path=node,host=host)
        ident,=self.add(e)
        grant=dict(path=node,key=node,endpointAddr=host,endpointPort="443",
                   type=3,action=1,isEndpointAddrRegex=0,scope=1,uuid="one",
                   creation={"NS.time":time.time()-978307200})
        with patch("events.snapshot",return_value=snapshot(e)), patch("review.ARCHIVE",Path(__file__)), \
                patch("eligibility.decode",return_value=[dict(grant,type=4,action=0),grant]), \
                patch("decision.decide",side_effect=AssertionError("already allowed")):
            triage.process(self.db,self.cfg,triage.take(self.db,self.cfg))
        self.assertFalse(triage.dispatch(self.db,self.cfg))
        self.assertEqual(routing.lookup(self.db,ident)["state"],"quiet")
        self.assertEqual(self.db.execute("select outcome from decisions").fetchone()[0],"already_allowed")
        self.send.assert_not_called()

    def test_exact_approval_excludes_lookalikes_revocation_and_conflicts(self):
        import standing
        node,host="/Applications/Widget.app","api.example.org"
        grant=dict(path=node,key=node,endpointAddr=host,endpointPort="443",
                   type=3,action=1,isEndpointAddrRegex=0,scope=1,uuid="one")
        def approval(rules):
            return standing.approval(rules,node,host,node)
        self.assertEqual(approval([grant]),grant)
        for changes in (dict(path="/usr/bin/node"),dict(key="node"),dict(isDisabled=1),dict(endpointPort="53"),
                        dict(endpointAddr="registry.npmjs.org.example.org"),dict(endpointAddr="*"),
                        dict(endpointPort="*"),dict(expiration=1),dict(isEndpointAddrRegex=1)):
            self.assertIsNone(approval([dict(grant,**changes)]))
        self.assertIsNone(approval([dict(grant,action=0),grant]))
        self.assertIsNone(approval([grant,dict(grant,type=4,action=0)]))

    def test_real_reblock_and_ip_only_event_remain_visible(self):
        import standing
        node,host="/Applications/Widget.app","api.example.org"
        e=entry(path=node,host=host)
        ident,=self.add(e)
        grant=dict(path=node,key=node,endpointAddr=host,endpointPort="443",
                   type=3,action=1,isEndpointAddrRegex=0,scope=1,uuid="one",
                   creation={"NS.time":time.time()-978307210})
        with patch("events.snapshot",return_value=snapshot(e)), patch("review.ARCHIVE",Path(__file__)), \
                patch("eligibility.decode",return_value=[grant]):
            self.run_vote("notify")
        self.assertTrue(triage.dispatch(self.db,self.cfg))
        self.send.assert_called_once()
        row=routing.lookup(self.db,ident)
        ip_only=dict(e,eventMessage=e["eventMessage"].split(" (rule:")[0]+" (rule: (null))")
        self.assertFalse(standing.named_block(row,snapshot(ip_only),time.time(),node,host))
