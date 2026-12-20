"""Exercise event ingestion, app policy, coordinator and isolated archive readback."""
import io
import json
import os
import runpy
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from test_cli import CLI,block,snapshot
from test_grants import first_contact
from test_recovery import PATH,KEY,HOST,EXT
sys.path.insert(0,CLI)
import brew_apply,buttons,decision,eligibility,events,recovery,routing,service_policy as policy
import agent_work,tasks,services,spool,studio,triage,standing,notice
from common import Problem
sys.path.pop(0)


class Provenance(unittest.TestCase):
    def test_unseen_developer_tool_and_registry(self):
        info={"LSApplicationCategoryType":"public.app-category.developer-tools"}
        for host in ("pypi.org","registry.npmjs.org","api.nuget.org","index.crates.io"):
            self.assertEqual(policy.relation(host,info,{},False),"registry")
            self.assertIsNone(policy.relation(host,{}, {},False))
            self.assertIsNone(policy.relation(host+".elsewhere.org",info,{},True))

    def test_declared_origins(self):
        for key,role in policy.FIELDS.items():
            self.assertEqual(policy.relation(HOST,{key:"https://"+HOST+"/v1"},{},False),role)
        self.assertEqual(policy.relation(HOST,{},{"com.apple.developer.associated-domains":
                                                ["webcredentials:"+HOST]},False),"login")
        info={"CFBundleIdentifier":"org.example.unseen"}
        self.assertEqual(policy.relation("api.example.org",info,{},True),"api")
        self.assertIsNone(policy.relation("api.example.org",info,{},False))
        for host in ("api.other.org","api.example.org.evil.org","metrics.example.org","logs.example.org",
                     "foo.github.io","10.0.0.1","1.1.1.1","api.example.local","api.xn--example.org"):
            self.assertIsNone(policy.relation(host,info,{},True))
        for url in ("http://"+HOST,"https://"+HOST+"@elsewhere.org","https://"+HOST+":123",
                    "https://"+HOST+".attacker.org","https://"+HOST+"/telemetry"):
            self.assertIsNone(policy.relation(HOST,{"APIBaseURL":url},{},False))

    def test_model_schema_refuses_authority(self):
        cfg=dict(provider="halogen",host="127.0.0.1",port=8731,model="auto")
        for vote in ("expected","review","allow","notify"):
            response={"model":"decider-4b","choices":[{"message":{"content":json.dumps({"choice":vote})}}]}
            with patch("decision.request",side_effect=[{"data":[{"id":"decider-4b"}]},response]) as req:
                if vote in ("expected","review"):
                    self.assertEqual(decision.infer(cfg,"service_update",False)[1],vote)
                else:
                    with self.assertRaises(Problem):
                        decision.infer(cfg,"service_update",False)
                self.assertNotIn(PATH,str(req.call_args))
                self.assertNotIn(HOST,str(req.call_args))


class Service(unittest.TestCase):
    def setUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.db=self.enterContext(spool.connect(self.root,"desktop","unified-log"))
        self.db.executescript(recovery.TABLES)
        self.db.execute(buttons.SCHEMA)
        self.db.execute(triage.SCHEMA)
        routing.install(self.db)
        self.assertFalse(policy.since(self.db))
        self.db.execute("UPDATE repair_config SET armed=?",(time.time()-5,))
        self.db.execute("UPDATE service_config SET since=?",(time.time()-4,))
        self.armed=recovery.active(self.db)
        self.cfg=dict(triage.policy(True,"D123456789",True),
                      decision=dict(provider="halogen",model="auto",host="127.0.0.1",port=8731))
        self.file=self.root/"fixture.plist"
        self.at=round(time.time(),6)
        self.raw=first_contact(self.at)
        self.file.write_bytes(self.raw)
        self.items=[]
        self.actions=[]
        def mock(name,answer):
            return self.enterContext(patch(name,return_value=answer))
        self.enterContext(patch("triage.STATE",self.root))
        self.enterContext(patch("review.ARCHIVE",self.file))
        mock("triage.settings",self.cfg)
        mock("history_scope.incident",{"state":"new"})
        mock("decision.profile",("utility","verified"))
        self.vote=mock("decision.decide",("decider-4b","expected"))
        self.proof=mock("service_policy.provenance",(KEY,"hash","update"))
        self.notice=mock("desktop.submit","native")
        self.health=mock("studio.health",(111,(222,EXT)))
        mock("studio.process",(222,EXT))
        mock("studio.guard",None)
        mock("studio.privileges",None)
        mock("studio.grant_preflight",None)
        self.filter=mock("brew_apply.filter_started",True)
        self.sleep=mock("time.sleep",None)
        self.kill=self.enterContext(patch("os.kill",side_effect=[None,ProcessLookupError()]))
        self.enterContext(patch("studio.run",side_effect=self.run_command))
        self.enterContext(patch("events.snapshot",side_effect=lambda _:snapshot(*self.items)))
        self.send=mock("triage.send","sent")

        self.enterContext(patch("studio.commit",side_effect=self.commit))

    def commit(self,job,after):
        self.assertEqual(job["op"],"grant")
        self.assertEqual(studio.rule_writer.render(self.file.read_bytes(),job),after)
        self.file.write_bytes(after)
        self.actions.extend(["add"]*len(job["items"])+["reload"])
        self.health.return_value=(112,(333,EXT))

    def run_command(self,*cmd,**kwargs):
        self.assertEqual(cmd[0],"/usr/bin/open")
        self.actions.append("open")
        return "",""

    def add(self,host=HOST,pid=222,port="443"):
        item=block(len(self.items)+1,path=PATH,at=self.at)
        item.update(processID=pid,processImagePath=EXT,eventMessage=f"blocked {PATH} -> {host}:{port} (rule: (null))")
        self.items.append(item)
        now=time.time()
        alerts,_=spool.ingest(self.db,events.parse(snapshot(item),now),now,now,triage.enqueue,routing.group)
        ident,=alerts
        triage.process(self.db,self.cfg,triage.take(self.db,self.cfg))
        return ident

    def poll(self):
        recovery.poll(self.db,self.armed,time.time())

    def state(self,ident):
        return routing.lookup(self.db,ident)["state"]

    def test_installed_cli_switch_and_status(self):
        def cli(action):
            with patch("sys.argv",[CLI,"services",action]),patch("recovery.installed"), \
                 patch("sys.stdout",new_callable=io.StringIO) as out,self.assertRaises(SystemExit) as code:
                runpy.run_path(CLI,run_name="__main__")
            self.assertEqual(code.exception.code,0)
            return json.loads(out.getvalue())
        self.assertFalse(cli("off")["enabled"])
        self.assertTrue(cli("enable")["enabled"])
        self.assertTrue(cli("status")["armed"])
        self.kill.assert_not_called()

    def test_prior_manual_choice_during_notice(self):
        ident=self.add()
        self.sleep.side_effect=lambda _:self.file.write_bytes(first_contact(self.at,type=3))
        self.poll()
        self.assertEqual(self.state(ident),"ask")
        self.kill.assert_not_called()

    def test_guard_beyond_lifetime_sends_to_review_without_restart(self):
        self.db.execute("UPDATE restart_guard SET resume=?",(time.time()+65,))
        ident=self.add()
        self.poll()
        self.assertEqual(self.state(ident),"ask")
        self.kill.assert_not_called()
        self.notice.assert_not_called()

    def test_unrelated_recent_success_waits_then_applies_once(self):
        now=time.time()
        self.db.execute("INSERT INTO repairs VALUES('previous','prior',?,'readback_only','native')",(now,))
        recovery.record_restart(self.db,now)
        ident=self.add()
        self.poll()
        self.assertEqual(self.state(ident),"service_pending")
        self.notice.assert_not_called()
        self.kill.assert_not_called()
        with patch("time.time",return_value=now+11):
            self.poll()
            self.poll()
        self.assertEqual(self.state(ident),"service_allowed")
        self.assertEqual(self.actions,["add","reload","open"])

    def test_expiring_neighbor_does_not_discard_newer_request(self):
        now=time.time()
        recovery.record_restart(self.db,now)
        ident=self.add()
        fresh=services.pending(self.db)[0]
        other=dict(fresh,id="other",queued=now-57)
        with patch("services.pending",return_value=[other,fresh]),patch("services.finish") as stop:
            self.poll()
            stop.assert_called_once_with(self.db,"other","guard")
        self.assertEqual(self.state(ident),"service_pending")
        self.kill.assert_not_called()

    def test_revalidate_changed_rule_after_spacing(self):
        now=time.time()
        recovery.record_restart(self.db,now)
        ident=self.add()
        self.poll()
        self.file.write_bytes(first_contact(self.at,type=3))
        with patch("time.time",return_value=now+11):
            self.poll()
        self.assertEqual(self.state(ident),"ask")
        self.kill.assert_not_called()

    def test_rolling_limit_survives_reopen(self):
        now=time.time()
        for offset in (0,11,22):
            self.assertTrue(brew_apply.free(self.db,now+offset))
            with spool.transaction(self.db):
                recovery.record_restart(self.db,now+offset)
        with spool.connect(self.root,"desktop") as db:
            self.assertFalse(brew_apply.free(db,now+59))
            self.assertEqual(recovery.restart_status(db,now+33)["restart_guard"],"burst")
            self.assertEqual(recovery.restart_wait(db,now+33),27)
            self.assertTrue(brew_apply.free(db,now+60))
            recovery.record_restart(db,now+60)
            self.assertEqual(recovery.restart_wait(db,now+60),11)

    def test_reblock_is_scoped_but_unsafe_write_still_latches(self):
        now=time.time()
        self.db.execute("INSERT INTO repairs VALUES('previous','prior',?,'blocked_again','native')",(now,))
        self.assertTrue(recovery.blocked(self.db,'previous'))
        self.assertFalse(recovery.blocked(self.db,'other'))
        self.assertTrue(brew_apply.free(self.db,now))
        self.db.execute("UPDATE repairs SET state='failed'")
        self.assertFalse(brew_apply.free(self.db,now+86400))

    def test_pending_expires_to_owner(self):
        ident=self.add()
        self.db.execute("UPDATE service_queue SET changed=changed-65")
        routing.expire(self.db)
        self.assertEqual(self.state(ident),"ask")
        self.poll()
        self.kill.assert_not_called()

    def test_local_service_policy_without_remote_ui(self):
        self.cfg.update(dm=None,owner_details=False)
        ident=self.add()
        self.assertEqual(self.state(ident),"service_pending")
        self.poll()
        self.assertEqual(self.state(ident),"service_allowed")
        self.assertEqual(self.actions,["add","reload","open"])
        self.send.assert_not_called()

    def test_single_new_app_and_no_replay(self):
        ident=self.add()
        self.assertEqual(self.vote.call_args.args[1],"service_update")
        self.assertEqual(self.state(ident),"service_pending")
        self.assertFalse(triage.dispatch(self.db,self.cfg))
        self.assertEqual(self.actions,[])
        self.poll()
        self.poll()
        self.assertEqual(self.actions,["add","reload","open"])
        self.assertEqual(self.state(ident),"service_allowed")
        row=self.db.execute("SELECT * FROM service_latency WHERE id=?",(ident,)).fetchone()
        self.assertGreaterEqual(row["total_ms"],row["review_ms"])
        self.notice.assert_called_once()
        self.assertLessEqual(len(self.notice.call_args.args[1]),64)
        self.send.assert_not_called()
        self.assertFalse(triage.dispatch(self.db,self.cfg))
        self.assertNotIn(HOST,str(list(self.db.iterdump())))
        self.assertEqual([x["action"] for x in eligibility.decode(self.file.read_bytes())],[0,1])
        self.assertFalse(brew_apply.free(self.db,time.time()))

    def test_verified_service_wakes_coordinator_and_shortens_notice(self):
        with patch.object(triage.service_ready,"set") as wake:
            ident=self.add()
            wake.assert_called_once()
        self.assertGreaterEqual(services.NOTICE_SECONDS,5)
        self.assertLess(services.NOTICE_SECONDS,recovery.GRACE)
        self.sleep.side_effect=lambda _:self.db.execute("UPDATE service_config SET since=0")
        self.poll()
        self.sleep.assert_called_once_with(services.NOTICE_SECONDS)
        self.assertIn(str(services.NOTICE_SECONDS)+"초",self.notice.call_args.args[1])
        self.assertEqual(self.state(ident),"ask")
        self.kill.assert_not_called()

    def test_verified_numeric_retry_skips_heuristic_lookup(self):
        def with_retry(_):
            first,=self.items
            retry=dict(first,machTimestamp=2,eventMessage=(
                f"blocked {PATH} -> 1.1.1.1:443 (rule: RULE: pid: all, path: {PATH}, "
                f"name: Example, endpoint addr: {HOST}, endpoint port: 443, action: 0, type: 4, disabled: 0, "
                "creation: today, expiration: never)"))
            return snapshot(first,retry)
        with patch("events.snapshot",side_effect=with_retry), \
             patch("notice.describe",side_effect=AssertionError("duplicate lookup")):
            ident=self.add("1.1.1.1")
        self.assertEqual(self.db.execute("SELECT signal FROM decisions WHERE id=?",(ident,)).fetchone()[0],
                         "numeric")
        self.assertEqual(self.state(ident),"service_pending")

    def test_access_setup_probes_installed_worker_and_propagates_failure(self):
        package=self.root/"luluctl.app/Contents/Resources/cli.pyz"
        with patch("sys.argv",[str(package)]),patch("recovery.installed"), \
                patch.dict(os.environ,LULUCTL_ACCESS_WINDOW=""),patch("subprocess.run") as launch, \
                patch("decision.monitor_test",return_value=1) as probe:
            with self.assertRaises(Problem):
                decision.request_access(None)
            launch.assert_not_called()
            self.assertEqual(decision.request_access(self.cfg["decision"]),1)
            launch.assert_called_once()
            self.assertEqual(launch.call_args.args[0],["/usr/bin/open","-n","-W",str(package.parents[2]),
                "--env","LULUCTL_ACCESS_WINDOW=1","--args","model","request-access"])
            probe.assert_called_once()

    def test_monitor_probe_does_not_count_fallback_as_remote_success(self):
        def answer(_):
            self.db.execute("UPDATE model_probe SET result=?,state='done' WHERE state='pending'",
                            (json.dumps(dict(model=model,vote="expected")),))
        self.db.execute(decision.PROBE)
        with patch("recovery.installed"),patch("decision.emit"):
            self.sleep.side_effect=answer
            for model,code in (("apple-service",1),("decider-4b",0)):
                self.db.execute("DELETE FROM model_probe")
                self.assertEqual(decision.monitor_test(),code)
        self.kill.assert_not_called()
        self.send.assert_not_called()

    def test_second_service_during_grace_one_restart(self):
        ident=self.add()
        second=[]
        def during(delay):
            if delay!=services.NOTICE_SECONDS: return
            data=plistlib.loads(self.raw)
            objects=data["$objects"]
            refs=next(o["NS.objects"] for o in objects if isinstance(o,dict) and list(o)==["NS.objects"])
            rule=objects[int(refs[0])].copy()
            for key,value in dict(endpointAddr="api.example.org",endpointHost="api.example.org",
                                  uuid="f2345678-1234-1234-1234-123456789ABC").items():
                rule[key]=plistlib.UID(len(objects))
                objects.append(value)
            refs.append(plistlib.UID(len(objects)))
            objects.append(rule)
            self.file.write_bytes(plistlib.dumps(data,fmt=plistlib.FMT_BINARY))
            second.append(self.add("api.example.org"))
        self.sleep.side_effect=during
        self.poll()
        self.assertEqual(self.actions,["add","add","reload","open"])
        self.assertEqual(recovery.restart_status(self.db,time.time())["restarts_in_window"],1)
        self.assertEqual([self.state(i) for i in (ident,*second)],["service_allowed"]*2)

    def test_approval_alone_insufficient(self):
        for changes in (dict(type=3),dict(isDisabled=1),dict(endpointPort="80"),dict(isEndpointAddrRegex=1)):
            self.file.write_bytes(first_contact(self.at,**changes))
            item=block(path=PATH,at=self.at)
            item.update(processID=222,processImagePath=EXT,eventMessage=f"blocked {PATH} -> {HOST}:443 (rule: (null))")
            e=events.parse(snapshot(item),time.time())[0]
            row=dict(id=policy.digest("incident:"+e.key),app=e.app,first=e.at,target="other")
            self.assertIsNone(policy.inspect(row,self.armed,policy.since(self.db),time.time(),snapshot=snapshot(item)))
        self.assertEqual(self.state(self.add()),"ask")
        self.kill.assert_not_called()

    def test_ip_alone_not_a_name(self):
        self.assertEqual(self.state(self.add("1.1.1.1")),"ask")

    def test_foreign_sender(self):
        self.assertEqual(self.state(self.add(pid=223)),"ask")

    def test_model_veto(self):
        self.vote.return_value=("decider-4b","review")
        self.assertEqual(self.state(self.add()),"ask")

    def test_no_model_no_write(self):
        self.vote.return_value=("unavailable","failed")
        self.assertEqual(self.state(self.add()),"ask")

    def test_probe_uses_worker_without_alerts_or_writes(self):
        self.db.execute(decision.PROBE)
        self.db.execute("INSERT INTO model_probe VALUES(1,?,'pending','')",(time.time(),))
        decision.probe_worker(self.db,self.cfg)
        decision.probe_worker(self.db,self.cfg)
        self.vote.assert_called_once()
        self.assertEqual(self.vote.call_args.args[1],"service_registry")
        self.assertEqual(self.db.execute("SELECT state FROM model_probe").fetchone()[0],"done")
        self.assertFalse(self.db.execute("SELECT * FROM incidents").fetchall())
        self.kill.assert_not_called()
        self.send.assert_not_called()

    def test_failed_unreachable_inventory_reports_reason(self):
        import errno
        self.assertEqual(decision.error_code(OSError(errno.EHOSTUNREACH,"private")),"host_unreachable")
        self.assertEqual(decision.error_code(OSError("private")),"model_transport")

    def test_same_verified_retry_is_not_a_second_vote_or_alert(self):
        self.vote.return_value=("unavailable","failed")
        first=self.add()
        self.assertEqual(self.state(first),"ask")
        # Same verified passive UUID and executable, a distinct observation.
        self.db.execute("UPDATE routing SET scope='prior-peer' WHERE id=?",(first,))
        second=self.add()
        self.assertEqual(self.state(second),"quiet")
        self.vote.assert_called_once()
        self.assertEqual(self.db.execute("SELECT outcome FROM decisions WHERE id=?",(second,)).fetchone()[0],
                         "service_repeat")
        self.kill.assert_not_called()

    def test_apple_only_after_transport_and_fixed_facts(self):
        with patch.object(Path,"is_file",return_value=True),patch("triage.run",return_value="expected") as run:
            for failure in ("inventory/host_unreachable","inventory/host_unreachable_local_network_denied",
                            "inference/model_timeout"):
                trace=dict(issues=failure,elapsed_ms=5)
                self.assertEqual(decision.fallback_service(self.cfg,"service_embedded_registry",False,
                    "other","unavailable","failed",trace),("apple-service","expected"))
                self.assertNotIn(HOST,run.call_args.args[1])
            run.reset_mock()
            for issue in ("inventory/model_auth","validation/invalid_model_reply","startup/model_helper"):
                self.assertEqual(decision.fallback_service(self.cfg,"service_update",False,"other",
                    "unavailable","failed",dict(issues=issue)),("unavailable","failed"))
            self.assertEqual(decision.fallback_service(self.cfg,"service_api",False,"other",
                "decider-4b","review",{}),("decider-4b","review"))
            run.assert_not_called()

    def test_apple_service_review_never_grants(self):
        self.vote.return_value=("unavailable","failed")
        with patch("decision.fallback_service",return_value=("apple-service","review")):
            self.assertEqual(self.state(self.add()),"ask")
        self.poll()
        self.kill.assert_not_called()

    def test_apple_can_only_queue_independently_verified_match(self):
        self.vote.return_value=("unavailable","failed")
        with patch("decision.fallback_service",return_value=("apple-service","expected")):
            self.assertEqual(self.state(self.add()),"service_pending")
        self.assertFalse(decision.service_model(dict(self.cfg,apple=False),"apple-service"))
        self.assertFalse(decision.service_model(self.cfg,"apple-local"))
        self.kill.assert_not_called()

    def test_no_backlog(self):
        self.db.execute("UPDATE service_config SET since=?",(self.at+1,))
        self.assertEqual(self.state(self.add()),"ask")

    def test_cancel_during_notice(self):
        ident=self.add()
        self.sleep.side_effect=lambda _: self.db.execute("UPDATE service_config SET since=0")
        self.poll()
        self.assertEqual(self.state(ident),"ask")
        self.kill.assert_not_called()

    def test_signature_changed(self):
        ident=self.add()
        self.proof.return_value=(KEY,"changed","update")
        self.poll()
        self.assertEqual(self.state(ident),"ask")
        self.kill.assert_not_called()

    def test_notice_failure(self):
        self.notice.return_value=None
        ident=self.add()
        self.poll()
        self.assertEqual(self.state(ident),"ask")
        self.kill.assert_not_called()

    def test_ambiguous_filter_latches(self):
        ident=self.add()
        self.filter.return_value=False
        self.poll()
        self.poll()
        self.assertEqual(self.actions,["add","reload","open"])
        self.assertEqual(self.state(ident),"service_failed")
        self.assertFalse(brew_apply.free(self.db,time.time()+86400))
