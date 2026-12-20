"""Public package only, temporary HOME, no real privileges, jobs or messages."""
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
import zipfile

from test_cli import CLI, ROOT, block, snapshot
from test_grants import first_contact
from test_recovery import archive, UID, HOST, KEY, PATH, EXT
sys.path.insert(0,CLI)
import buttons, eligibility, events, permissions, recovery, review, routing, rule_writer
import slack_route, spool, studio, triage
sys.path.pop(0)


class Standalone(unittest.TestCase):
    def setUp(self):
        self.home=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.state=self.home/"Library/Application Support/luluctl"
        self.state.parent.mkdir(parents=True)
        self.enterContext(patch("triage.STATE",self.state))
        self.enterContext(patch("triage.CONFIG",self.state/"review.json"))
        self.db=self.enterContext(spool.connect(self.state,"desktop","unified-log"))
        self.db.executescript(recovery.TABLES)
        self.db.execute(triage.SCHEMA)
        self.db.execute(buttons.SCHEMA)
        routing.install(self.db)
        self.path=self.home/"rules.plist"
        self.enterContext(patch("studio.ARCHIVE",self.path))
        self.enterContext(patch("review.ARCHIVE",self.path))
        self.enterContext(patch("studio.identity",return_value=KEY))
        self.enterContext(patch("studio.health",return_value=(111,(222,EXT))))
        self.enterContext(patch("studio.privileges"))
        self.enterContext(patch("recovery.installed"))
        self.send=self.enterContext(patch("triage.send",side_effect=AssertionError("external send")))
        self.apply=self.enterContext(patch("studio.apply",side_effect=AssertionError("unexpected apply")))
        self.enterContext(patch("studio.observe",return_value="readback_only"))

    def cli(self,*args,code=0):
        with patch("sys.argv",[CLI,*args]),patch("sys.stdout",io.StringIO()) as out, \
                patch("sys.stderr",io.StringIO()) as err,self.assertRaises(SystemExit) as status:
            runpy.run_path(CLI,run_name="__main__")
        self.assertEqual(status.exception.code or 0,code,err.getvalue())
        return [json.loads(line) for line in (out.getvalue()+err.getvalue()).splitlines()]

    def incident(self,prior=False):
        self.path.write_bytes(archive(time.time()) if prior else first_contact(time.time()))
        self.cli("repair","arm")
        at=time.time()
        self.path.write_bytes(archive(at) if prior else first_contact(at))
        event=block(path=PATH,at=at)
        event.update(processID=222,processImagePath=EXT,
                     eventMessage=f"blocked {PATH} -> {HOST}:443 (rule: (null))")
        raw=snapshot(event).encode()
        self.enterContext(patch("events.snapshot",return_value=raw))
        now=time.time()
        batch,_=spool.ingest(self.db,events.parse(raw,now),now,now,triage.enqueue,routing.group)
        triage.dispatch(self.db,triage.settings())
        ident,=batch
        self.assertEqual(self.cli("review","list")[0]["state"],"question")
        return ident[:8]

    def test_local_grant_and_replay(self):
        ident=self.incident()
        preview,=self.cli("review","decide",ident,"allow")
        self.assertEqual(preview["endpoint"],HOST+":443")
        self.assertNotIn(PATH,str(preview))
        self.apply.assert_not_called()
        self.cli("review","decide",ident,"allow","--confirm","wrong",code=2)
        def commit(plan,armed,live):
            self.assertTrue(live())
            _,after=studio.prepare(self.path.read_bytes(),(222,EXT),"grant",[plan.uid])
            self.path.write_bytes(after)
            return 222,EXT
        self.apply.side_effect=commit
        args=("review","decide",ident,"allow","--confirm",preview["confirm"])
        notice,result=self.cli(*args)
        self.assertEqual((notice["kind"],result["state"]),("restart_notice","readback_only"))
        self.cli(*args,code=2)
        self.apply.assert_called_once()
        self.send.assert_not_called()

    def test_local_restore_stale_archive_and_keep(self):
        ident=self.incident(prior=True)
        args=("review","decide",ident,"restore")
        preview,=self.cli(*args)
        self.path.write_bytes(archive(time.time()))
        self.cli(*args,"--confirm",preview["confirm"],code=2)
        self.cli("review","decide",ident,"keep")
        self.cli(*args,code=2)
        self.apply.assert_not_called()

    def test_stdio_no_mutator_or_confirmation(self):
        ident=self.incident()
        methods=[("initialize",dict(protocolVersion="2025-11-25")),
                 ("notifications/initialized",{}),("tools/list",{}),
                 ("tools/call",dict(name="luluctl_review",arguments=dict(id=ident))),
                 ("tools/call",dict(name="luluctl_propose",arguments=dict(id=ident,action="allow",confirm="fake"))),
                 ("tools/call",dict(name="luluctl_review",arguments=dict(id="--help")))]
        request="".join(json.dumps(dict(jsonrpc="2.0",method=m,params=p,**({} if i==1 else {"id":i})))+"\n"
                        for i,(m,p) in enumerate(methods))
        r=subprocess.run([CLI,"mcp"],input=request,text=True,capture_output=True,timeout=8,
                         env=dict(os.environ,HOME=str(self.home)),check=True)
        rows=[json.loads(line) for line in r.stdout.splitlines()]
        self.assertEqual(len(rows),5)
        self.assertEqual(rows[0]["result"]["protocolVersion"],"2025-11-25")
        self.assertEqual(len(rows[1]["result"]["tools"]),4)
        self.assertIn(ident,str(rows[2]["result"]))
        self.assertNotIn(HOST,r.stdout)
        self.assertNotIn(PATH,r.stdout)
        for row in rows[3:]:
            self.assertEqual(row["error"]["code"],-32602)
        self.apply.assert_not_called()

    def test_writer_rejects_input_expansion_and_manual_block(self):
        raw=first_contact(time.time())
        job,after=studio.prepare(raw,(222,EXT),"grant",[UID])
        self.assertEqual(rule_writer.render(raw,job),after)
        for bad in [dict(job,file="/tmp/other"),dict(job,op="reload"),dict(job,items=[UID,UID]),
                    dict(job,items=["not-a-rule"]),dict(job,before="bad")]:
            with self.assertRaises((ValueError,KeyError)):
                rule_writer.render(raw,bad)
        manual=first_contact(time.time(),type=3)
        with self.assertRaises(ValueError):
            rule_writer.render(manual,dict(job,before=rule_writer.sha(manual)))
        with self.assertRaises(ValueError):
            rule_writer.render(raw,dict(job,op="restore"))

    def test_writer_backup_atomic_and_concurrent_change(self):
        raw=first_contact(time.time())
        self.path.write_bytes(raw)
        job,after=studio.prepare(raw,(222,EXT),"grant",[UID])
        with patch.object(rule_writer,"BASE",self.home),patch.object(rule_writer,"ARCHIVE",self.path), \
                patch.object(rule_writer,"safe",side_effect=lambda p:p.lstat()), \
                patch.object(rule_writer.os,"fchown"):
            rule_writer.store(raw,after,self.path.stat())
            self.assertEqual(self.path.read_bytes(),after)
            backup,=self.home.glob("before-*")
            self.assertEqual(backup.read_bytes(),raw)
            self.assertEqual(backup.stat().st_mode&0o777,0o600)
            with self.assertRaises(ValueError):
                rule_writer.store(b"other",raw,self.path.stat())
            self.assertEqual(self.path.read_bytes(),after)

    def test_same_archive_bytes_in_system_interpreter(self):
        with zipfile.ZipFile(CLI) as z:
            self.assertEqual(z.read("rule_writer.py"),(ROOT/"src/rule_writer.py").read_bytes())
        compile(permissions.BOOTSTRAP,"setup","exec")
        raw=first_contact(time.time())
        job,after=studio.prepare(raw,(222,EXT),"grant",[UID])
        self.path.write_bytes(raw)
        code="""import runpy,sys,json,pathlib
writer=runpy.run_path(sys.argv[1])
raw=pathlib.Path(sys.argv[2]).read_bytes()
print(writer['sha'](writer['render'](raw,json.load(sys.stdin))))"""
        r=subprocess.run(["/usr/bin/python3","-IS","-c",code,ROOT/"src/rule_writer.py",self.path],
                         input=json.dumps(job),text=True,capture_output=True,check=True)
        self.assertEqual(r.stdout.strip(),rule_writer.sha(after))

    def test_permission_command_has_no_interpreter_or_user_arguments(self):
        with patch("permissions.writer.safe"),patch("sys.argv",[CLI]), \
                patch.object(Path,"read_bytes",return_value=permissions.source()), \
                patch("permissions.subprocess.run",return_value=subprocess.CompletedProcess([],0,b"ready")) as run:
            permissions.invoke({"check":1},b"ready")
            self.assertEqual(run.call_args.args[0],["/usr/bin/sudo","-n","/private/var/db/luluctl/writer"])
            self.assertEqual(json.loads(run.call_args.kwargs["input"]),{"check":1})

    def test_optional_relay_is_bound_to_configured_dm(self):
        cfg=triage.policy(False,"D123456789",True,"relay")
        body=dict(type="block_actions",channel=dict(id=cfg["dm"]),user=dict(id="owner"),
                  actions=[dict(value="a"*32,action_id="luluctl_keep_v2")],message=dict(ts="12.1"))
        with patch("triage.settings",return_value=cfg),patch("buttons.client",return_value=(Mock(),"owner")), \
                patch("buttons.respond") as receive:
            slack_route.handle(cfg,body)
            receive.assert_called_once()
            with self.assertRaises(triage.Problem):
                slack_route.handle(cfg,dict(body,channel=dict(id="D000000000")))
            receive.assert_called_once()

    def test_writer_independently_bounds_bursts_and_legacy_lock(self):
        with patch.object(rule_writer,"BASE",self.home),patch.object(rule_writer,"safe"):
            with self.assertRaises(ValueError):
                rule_writer.restart_window(100,159)
            self.assertEqual(rule_writer.restart_window(100,160),[])
            path=self.home/"restart-window"
            path.write_text("[100,111,122]")
            with self.assertRaises(ValueError):
                rule_writer.restart_window(122,159)
            self.assertEqual(rule_writer.restart_window(122,160),[111,122])
            path.write_text("[150]")
            with self.assertRaises(ValueError):
                rule_writer.restart_window(150,159)
            self.assertEqual(rule_writer.restart_window(150,160),[150])
            with self.assertRaises(ValueError):
                rule_writer.restart_window(155,160)

    def test_helper_protocol_atomic_commit_and_duplicate_guard(self):
        # Simulate only platform checks. Keep the real lock, job, backup and replace.
        from types import SimpleNamespace
        directory=self.home/"LuLu"
        directory.mkdir()
        target=directory/"rules.plist"
        raw=first_contact(time.time())
        target.write_bytes(raw)
        (directory/"preferences.plist").write_bytes(plistlib.dumps(dict(
            passiveMode=1,passiveModeAction=1,passiveModeRules=1)))
        info=directory/"Info.plist"
        info.write_bytes(plistlib.dumps({"CFBundleShortVersionString":"4.6.0"}))
        (self.home/"owner").write_text("501")
        job,after=studio.prepare(raw,(222,EXT),"grant",[UID])
        packet=json.dumps(dict(job=job,after=rule_writer.sha(after))).encode()
        def mock(name,**kw):
            return self.enterContext(patch("rule_writer."+name,**kw))
        mock("INFO",new=info.resolve())
        mock("BASE",new=self.home)
        mock("ARCHIVE",new=target)
        mock("safe",side_effect=lambda p,*args:p.lstat())
        mock("extension",side_effect=[222,222,333])
        mock("sys",new=SimpleNamespace(flags=SimpleNamespace(isolated=True,no_site=True),
             argv=["writer"],stdin=SimpleNamespace(buffer=io.BytesIO(packet))))
        mock("signal.alarm")
        mock("time.sleep")
        mock("os.umask")
        mock("os.chdir")
        mock("os.fchown")
        mock("os.geteuid",return_value=0)
        mock("subprocess.run",return_value=SimpleNamespace(returncode=1))
        kill=mock("os.kill")
        self.enterContext(patch.dict(os.environ,SUDO_UID="501"))
        with patch("sys.stdout",io.StringIO()) as out:
            rule_writer.serve()
            self.assertEqual(out.getvalue().strip(),"committed")
        kill.assert_called_once_with(222,rule_writer.signal.SIGTERM)
        self.assertEqual(target.read_bytes(),after)
        rule_writer.sys.stdin.buffer=io.BytesIO(packet)
        with self.assertRaises(ValueError):
            rule_writer.serve()
        kill.assert_called_once()
