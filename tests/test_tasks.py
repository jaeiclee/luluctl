import os
import sys
import time
import unittest
from unittest.mock import Mock,patch
from urllib.error import URLError,HTTPError
from urllib.request import Request
from pathlib import Path

from test_cli import CLI,block,snapshot
import test_services as svc
from test_grants import first_contact
sys.path[:0]=[CLI,str(Path(__file__).resolve().parents[1]/"examples")]
import tasks,luluctl_task,events,spool,routing,triage,eligibility,studio
from common import Problem,digest
del sys.path[:2]

APP="/opt/homebrew/Cellar/python@3.13/3.13.1/Frameworks/Python.framework/Versions/3.13/Resources/Python.app"
HOST="news.example.org"


class Task(unittest.TestCase):
    def setUp(self):
        t=self.t=svc.Service("test_single_new_app_and_no_replay")
        self.addCleanup(t.doCleanups)
        t.setUp()
        t.db.execute(tasks.SCHEMA)
        self.enterContext(patch("history_scope.incident",return_value=None))
        self.enterContext(patch("test_recovery.PATH",APP))
        self.enterContext(patch("test_recovery.KEY",APP))
        self.attest=self.enterContext(patch("tasks.validate"))
        ticket=self.live=tasks.Ticket("listings",dict(app=APP,sha="sha",identity="example:issuer"),
            digest(HOST),123,(),begin=t.at-0.5,failed=t.at+0.01)
        ticket.ready.set()
        self.enterContext(patch.dict(tasks.ACTIVE,{ticket.token:ticket},clear=True))
        t.proof.side_effect=Problem("not_signed")

    def incident(self,kind=4,age=0):
        t=self.t
        t.file.write_bytes(first_contact(t.at-age,endpointAddr=HOST,endpointHost=HOST,type=kind))
        event=block(1,path=APP,at=t.at)
        detail=(f"RULE: pid: all, path: {APP}, name: Python, endpoint addr: {HOST}, "
                f"endpoint port: 443, action: 0, type: {kind}, disabled: 0, creation: today, expiration: never")
        event.update(processID=222,processImagePath=svc.EXT,
                     eventMessage=f"blocked {APP} -> 8.8.8.8:443 (rule: {detail})")
        t.items.append(event)
        now=time.time()
        ids,_=spool.ingest(t.db,events.parse(snapshot(event),now),now,now,triage.enqueue,routing.group)
        ident,=ids
        triage.process(t.db,t.cfg,triage.take(t.db,t.cfg))
        return ident

    def test_one_grant_and_resume_after_readback(self):
        ident=self.incident()
        t=self.t
        self.assertEqual(t.state(ident),"service_pending")
        self.assertEqual(t.vote.call_args.args[1],"service_task_get")
        self.assertNotIn(HOST,str(t.vote.call_args))
        self.assertFalse(self.live.retry)
        t.poll()
        self.assertEqual(t.state(ident),"service_allowed")
        self.assertTrue(self.live.retry)
        self.assertEqual(t.actions,["add","reload","open"])
        grant,=[r for r in eligibility.decode(t.file.read_bytes()) if r["action"]]
        self.assertEqual((grant["path"],grant["endpointAddr"],grant["endpointPort"]),(APP,HOST,"443"))
        self.assertEqual(t.db.execute("SELECT task FROM task_links").fetchone()[0],"listings")
        t.send.assert_not_called()

    def test_ambiguous_peer(self):
        tasks.ACTIVE["another"]=self.live
        self.assertEqual(self.t.state(self.incident()),"ask")
        self.t.kill.assert_not_called()

    def test_manual_deny(self):
        self.assertEqual(self.t.state(self.incident(3)),"ask")
        self.t.kill.assert_not_called()

    def test_model_veto(self):
        self.t.vote.return_value=("decider-4b","review")
        self.assertEqual(self.t.state(self.incident()),"quiet")
        self.assertFalse(self.live.retry)

    def test_agent_changed_before_commit(self):
        ident=self.incident()
        self.attest.side_effect=Problem("agent_changed")
        self.t.poll()
        self.t.kill.assert_not_called()
        self.assertFalse(self.live.retry)
        self.assertEqual(self.t.state(ident),"quiet")

    def test_stale_or_wrong_request(self):
        self.live.host=digest("other.example.org")
        self.assertEqual(self.t.state(self.incident()),"ask")
        self.t.kill.assert_not_called()

    def test_pre_enrollment_log(self):
        self.live.begin=self.t.at+1
        self.assertEqual(self.t.state(self.incident()),"ask")
        self.t.kill.assert_not_called()

    def test_no_retry_after_filter_failure(self):
        self.t.filter.return_value=False
        self.incident()
        self.t.poll()
        self.assertFalse(self.live.retry)

    def test_process_must_be_registered_agent_descendant(self):
        cfg=dict(project="/project",exe="/python",agent="/agent")
        with patch("tasks.peer",return_value=(2,"time","/python","/project")), \
                patch("tasks.process",return_value=(1,"start","/other")):
            with self.assertRaises(Problem):
                tasks.identify(5,cfg)
        with patch("tasks.peer",return_value=(2,"time","/python","/other")):
            with self.assertRaises(Problem):
                tasks.identify(5,cfg)

    def test_missing_or_changed_client(self):
        self.attest.side_effect=Problem("task_changed")
        self.assertEqual(self.t.state(self.incident()),"ask")
        self.t.kill.assert_not_called()

    def test_native_warning_all_roles_fit_swift_limit(self):
        import services
        for role in (None,"home_api","home_inference","home_web","task_get","registry","download","update","login","api"):
            for delay in (6,45):
                msg=services.warning_text(role,delay)
                self.assertLessEqual(len(msg),64)
                self.assertIn("LuLu 재시작",msg)
                self.assertIn("luluctl services off",msg)

    def test_failed_notice_is_not_a_slack_question(self):
        ident=self.incident()
        self.t.notice.return_value=None
        self.t.poll()
        self.assertFalse(triage.dispatch(self.t.db,self.t.cfg))
        self.assertEqual(self.t.db.execute("SELECT state FROM service_queue").fetchone()[0],"notice_failed")
        self.assertEqual(self.t.state(ident),"quiet")
        self.t.kill.assert_not_called()
        self.assertFalse(self.live.retry)

    def test_destinations(self):
        for url in ("http://news.example.org/","https://localhost/","https://example.org/?token=x",
                    "https://metrics.example.org/","https://a@news.example.org/","https://example.org:443/"):
            with self.assertRaises(Problem):
                tasks.origin(url)

    def test_client_retries_only_after_confirmation(self):
        req=Request("https://news.example.org/list")
        conn=Mock()
        conn.__enter__=Mock()
        conn.__exit__=Mock(return_value=False)
        conn.recv.return_value=b"R"
        with patch("luluctl_task.connect",return_value=conn):
            opener=Mock()
            result=Mock(status=200,url=req.full_url)
            opener.open.side_effect=[URLError(ConnectionRefusedError()),result]
            self.assertIs(luluctl_task.open_get(opener,req,3),result)
            self.assertEqual(opener.open.call_count,2)
            self.assertEqual(conn.sendall.call_args.args,(b"Y",))
            for error in [HTTPError(req.full_url,403,"deny",{},None),URLError(ConnectionRefusedError())]:
                opener.reset_mock()
                opener.open.side_effect=error
                conn.recv.return_value=b""
                with self.assertRaises(URLError):
                    luluctl_task.open_get(opener,req,3)
                self.assertEqual(opener.open.call_count,1)
                if isinstance(error,HTTPError):
                    error.close()
