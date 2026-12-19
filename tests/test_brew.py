"""Use a private cellar and archive, never a live restart or network call."""
import hashlib
import json
from pathlib import Path
from datetime import datetime,timezone
import plistlib
import sys
import tarfile
import tempfile
import time
import unittest
from unittest.mock import patch

from test_cli import CLI
sys.path.insert(0,CLI)
import bottle, brew, brew_apply, buttons, desktop, eligibility, history_scope, monitor
import recovery, review, routing, spool, studio, triage
from common import digest, Problem
sys.path.pop(0)


class Upgrade(unittest.TestCase):
    def setUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.name="sample"
        self.rack=self.root/"Cellar"/self.name
        self.opt=self.root/"opt"/self.name
        self.opt.parent.mkdir()
        self.old=self.make("1.9",b"old",int(time.time())-120)
        self.new=self.make("1.10",b"new",int(time.time())-40)
        self.opt.symlink_to(self.new.parents[1])
        self.enterContext(patch.object(bottle,"PREFIX",self.root))
        self.enterContext(patch.object(bottle,"CELLAR",self.root/"Cellar"))
        self.enterContext(patch.object(bottle,"CACHE",self.root/"cache"))
        self.enterContext(patch.object(triage,"STATE",self.root/"state"))
        self.enterContext(patch.object(review,"ARCHIVE",self.root/"rules.plist"))
        self.db=self.enterContext(spool.connect(triage.STATE,"desktop","unified-log"))
        routing.install(self.db)
        self.db.execute(buttons.SCHEMA)
        self.db.executescript(recovery.TABLES+brew.TABLES)
        self.db.execute("UPDATE repair_config SET armed=?",(time.time()-200,))
        self.history=dict(version=1,roots=[digest(str(self.rack))],files={
            digest(str(self.old)):dict(root=digest(str(self.rack)),name=digest("sample"),
                basis="traffic",role="developer",sha256=hashlib.sha256(b"old").hexdigest())})
        monitor.atomic(history_scope.location(),json.dumps(self.history))
        self.rules=[self.rule(self.old,1,"api.example.org","443"),self.rule(self.old,0,"ads.example.org","443")]
        self.bind=dict(version="1.9",installed=int(time.time())-120,items={digest(str(self.old)):[brew.token(r) for r in self.rules]})
        self.start=int(time.time())-90

    def make(self,v,content,stamp):
        p=self.rack/v/"bin/sample"
        p.parent.mkdir(parents=True)
        p.write_bytes(content)
        p.chmod(0o700)
        rec=dict(arch="arm64",poured_from_bottle=True,built_as_bottle=True,time=stamp,
                 source=dict(tap="homebrew/core",spec="stable",versions=dict(stable=v)))
        (self.rack/v/"INSTALL_RECEIPT.json").write_text(json.dumps(rec))
        return p

    def rule(self,p,action,host,port):
        return dict(path=str(p),key=str(p),uuid=digest(host),type=3,action=action,isDisabled=None,
                    endpointAddr=host,endpointPort=port,isEndpointAddrRegex=0,scope=1)

    def check(self):
        with patch("bottle.verify",return_value={self.new:hashlib.sha256(b"new").hexdigest()}):
            return brew.check_formula(self.name,self.bind,self.rules,self.history,{self.name:{}},self.start)

    def test_scope_and_exceptions_before_allow(self):
        move=self.check()
        self.assertEqual([s[6] for s in move.steps[:2]],["block","allow"])
        self.assertEqual(move.steps[1][8:11],["api.example.org","--port","443"])
        self.assertEqual(move.steps[2],["disable","--key",str(self.old),"--uuid",self.rules[0]["uuid"]])
        self.old.unlink()
        self.assertEqual(self.check().steps,move.steps)
        self.new.write_bytes(b"changed")
        with self.assertRaises(Problem):
            brew_apply.unchanged([move])

    def test_revocation_downgrade_manual_target_and_replacement(self):
        for field,val in [("action",0),("endpointAddr","*"),("isDisabled",1),("scope",2),("protocol",6)]:
            with patch.dict(self.rules[0],{field:val}),self.assertRaises(Problem):
                self.check()
        self.rules.append(self.rule(self.new,0,"api.example.org","443"))
        with self.assertRaises(Problem):
            self.check()
        self.rules.pop()
        with patch.dict(self.bind,version="1.11"),self.assertRaises(Problem):
            self.check()
        self.old.write_bytes(b"replacement")
        with self.assertRaises(Problem):
            self.check()

    def test_foreign_receipt_and_link(self):
        rec=self.new.parents[1]/"INSTALL_RECEIPT.json"
        data=json.loads(rec.read_text())
        data["source"]["tap"]="third/party"
        rec.write_text(json.dumps(data))
        with self.assertRaises(Problem):
            self.check()
        self.opt.unlink()
        self.opt.symlink_to(self.root)
        with self.assertRaises(Problem):
            bottle.current(self.name)

    def test_tampered_cache_or_executable_rejected(self):
        downloads=bottle.CACHE/"downloads"
        downloads.mkdir(parents=True)
        f=downloads/f"test--sample--1.10.{bottle.TAG}.bottle.tar.gz"
        with tarfile.open(f,"w:gz") as t:
            t.add(self.new,arcname="sample/1.10/bin/sample")
        meta=dict(stable_version="1.10",bottle_checksum=hashlib.sha256(f.read_bytes()).hexdigest())
        self.new.write_bytes(b"not the package")
        with self.assertRaises(Problem):
            bottle.verify(self.new.parents[1],[self.new],meta)
        f.write_bytes(b"spoof")
        with self.assertRaisesRegex(Problem,"bottle_checksum"):
            bottle.verify(self.new.parents[1],[self.new],meta)

    def prepare(self):
        if not studio.WRITER.exists():
            self.skipTest("requires pinned pinned writer")
        self.real=studio.run
        self.writer=studio.writer()
        # No real command in the migration may use sudo, open, or kill.
        review.ARCHIVE.write_bytes(plistlib.dumps({"$archiver":"NSKeyedArchiver",
            "$objects":["$null",{"NS.keys":[],"NS.objects":[]}],
            "$top":{"root":plistlib.UID(1)}},fmt=plistlib.FMT_BINARY))
        self.opt.unlink()
        self.opt.symlink_to(self.old.parents[1])
        for action,host,port in (("allow","*","*"),("block","ads.example.org","443")):
            self.real(*self.writer,"--file",str(review.ARCHIVE),"add","--key",str(self.old),
                      "--path",str(self.old),"--action",action,"--addr",host,"--port",port)
        registry,skipped=brew.enroll(eligibility.decode(review.ARCHIVE.read_bytes()),self.history)
        self.assertFalse(skipped)
        self.db.execute("UPDATE brew_settings SET enabled=1,enrolled=?,registry=?",(self.start,json.dumps(registry)))
        self.opt.unlink()
        self.opt.symlink_to(self.new.parents[1])
        self.restarts=0
        self.started=self.enterContext(patch("brew_apply.filter_started",return_value=True))
        def run(*args,**kw):
            if args[0]=="/usr/bin/open":return "",""
            if args[0]=="/usr/bin/sudo":
                if "-l" in args:return "",""
                if "reload" in args:
                    self.restarts+=1
                    return "respawned",""
                self.assertEqual(args[4],"add" if "add" in args else "disable")
                return self.real(*self.writer,"--file",str(review.ARCHIVE),*args[4:])
            self.assertIn("--file",args)
            return self.real(*args)
        self.enterContext(patch("studio.run",side_effect=run))
        self.enterContext(patch("studio.health",side_effect=lambda:(101+self.restarts,(201+self.restarts,"filter"))))
        self.enterContext(patch("studio.process",return_value=(201,"filter")))
        self.enterContext(patch("studio.guard"))
        self.enterContext(patch("studio.privileges"))
        self.enterContext(patch("os.kill",side_effect=[None,ProcessLookupError()]))
        self.enterContext(patch("time.sleep"))
        self.enterContext(patch("bottle.catalog",return_value={self.name:{}}))
        self.enterContext(patch("bottle.verify",return_value={self.new:hashlib.sha256(b"new").hexdigest()}))
        self.enterContext(patch("triage.settings",return_value=triage.policy(True,True,"D123456789",True)))
        self.send=self.enterContext(patch("triage.send",return_value="sent"))
        self.post=self.enterContext(patch("desktop.submit",return_value="native"))

    def tick(self):
        cache={}
        brew_apply.tick(self.db,cache)
        cache["wait"]=0
        brew_apply.tick(self.db,cache)
        return self.db.execute("SELECT state FROM brew_history").fetchone()[0]

    def test_from_detection_through_verified_readback_and_second_scan(self):
        self.prepare()
        self.assertEqual(self.tick(),"migrated")
        self.assertEqual(self.tick(),"migrated")
        self.assertEqual(self.restarts,1)
        self.assertEqual(self.send.call_count,2)
        self.assertEqual(history_scope.inspect(str(self.new))["state"],"known")
        self.assertEqual(brew.detect(brew.state(self.db)),{})
        live=eligibility.decode(review.ARCHIVE.read_bytes())
        self.assertEqual([r["action"] for r in brew.policy(live,str(self.old))],[0])
        self.assertEqual([r["action"] for r in brew.policy(live,str(self.new))],[0,1])
        self.assertEqual(self.db.execute("SELECT count(*) FROM repairs").fetchone()[0],1)

    def test_after_write_failure_latches_without_another_restart(self):
        self.prepare()
        with patch("brew_apply.apply",side_effect=lambda raw,moves,expected,live,mark:(mark(),1/0)):
            self.assertEqual(self.tick(),"failed")
        self.assertEqual(self.db.execute("SELECT state FROM repairs").fetchone()[0],"failed")
        self.assertEqual(self.tick(),"failed")
        self.assertEqual(self.restarts,0)
        backup,=triage.STATE.glob("brew-before-*")
        self.assertEqual(backup.stat().st_mode & 0o777,0o600)
        self.assertEqual(backup.read_bytes(),review.ARCHIVE.read_bytes())

    def test_passive_needs_fresh_exact_evidence_and_no_telemetry(self):
        target=dict(self.rule(self.new,0,"api.example.org","443"),type=4,
                    creation={"NS.time":time.time()-eligibility.APPLE_EPOCH-1})
        self.rules.append(target)
        self.assertEqual(self.check().steps[-1][-1],target["uuid"])
        with patch.dict(target,creation={"NS.time":1}),self.assertRaises(Problem):
            self.check()
        with patch.dict(target,endpointAddr="telemetry.example.org"),self.assertRaises(Problem):
            self.check()
        with patch("events.snapshot",return_value=b'{"finished":1,"count":0}'):
            self.assertFalse(brew_apply.confirmed_passive(target,(1,"sender")))

    def test_wait_for_marker_from_new_filter_only(self):
        now=time.time()
        def line(pid,when,image="filter"):
            stamp=datetime.fromtimestamp(when,timezone.utc).isoformat()
            return json.dumps(dict(timestamp=stamp,processID=pid,processImagePath=image,
                       subsystem="com.objective-see.lulu",eventMessage="filter started")),""
        replies=[line(1,now),line(2,now-60),line(2,now,"other"),line(2,now)]
        with patch("studio.run",side_effect=replies),patch("time.sleep") as pause:
            self.assertTrue(brew_apply.filter_started((2,"filter"),now-1))
            self.assertEqual(pause.call_count,3)
        with patch("studio.run",return_value=("", "")),patch("time.sleep") as pause:
            self.assertFalse(brew_apply.filter_started((2,"filter"),now-1))
            self.assertEqual(pause.call_count,11)

    def test_missing_marker_never_claims_filter_started_or_reloads_again(self):
        self.prepare()
        self.started.return_value=False
        self.assertEqual(self.tick(),"filter_unconfirmed")
        self.assertIn("시작 기록 미확인",self.send.call_args.args[1])
        self.assertEqual(self.tick(),"filter_unconfirmed")
        self.assertEqual(self.restarts,1)

    def test_no_warning_no_write_no_repeat(self):
        self.prepare()
        original=review.ARCHIVE.read_bytes()
        self.post.return_value=None
        self.assertEqual(self.tick(),"notice_failed")
        self.db.execute("UPDATE repairs SET created=0")
        self.tick()
        self.assertEqual(self.restarts,0)
        self.assertEqual(review.ARCHIVE.read_bytes(),original)
        self.send.assert_called_once()

    def test_owner_cancellation_during_warning(self):
        self.prepare()
        original=review.ARCHIVE.read_bytes()
        self.send.side_effect=lambda *args:self.db.execute("UPDATE brew_settings SET enabled=0") and "sent"
        self.assertEqual(self.tick(),"cancelled")
        self.assertEqual(review.ARCHIVE.read_bytes(),original)
        self.assertEqual(self.restarts,0)
