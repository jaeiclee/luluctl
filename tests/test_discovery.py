"""First-seen app attribution with no catalog, no real network and no writer."""
import os
from pathlib import Path
import plistlib
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from test_cli import CLI, block, snapshot
sys.path.insert(0,CLI)
import attribution, buttons, discovery, events, hermes_review, notice, triage
from common import digest
sys.path.pop(0)


class FirstEncounter(unittest.TestCase):
    def setUp(self):
        self.dir=Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(patch.object(attribution,"CATALOG",self.dir/"no-catalog"))
        self.signature=self.enterContext(patch("discovery.signer",return_value=("verified","org.sample.photos")))
        self.apple=self.enterContext(patch("discovery.on_device",return_value="unknown"))
        self.enterContext(patch("discovery.command",return_value=""))

    def make_app(self,category=None,helper=False):
        base=self.dir/"PrivateWorkspace"/"Lumen.app"/"Contents"
        name="SyncHelper" if helper else "Lumen"
        exe=base/"MacOS"/name
        exe.parent.mkdir(parents=True)
        exe.write_bytes(b"fixture")
        info=dict(CFBundleDisplayName="Lumen Studio",CFBundleExecutable="Lumen")
        if category:
            info.update(LSApplicationCategoryType="public.app-category."+category)
        (base/"Info.plist").write_bytes(plistlib.dumps(info))
        return str(exe)

    def info(self,path,host="sync.vendor.example",discover=True):
        rec=block(1,path)
        rec["eventMessage"]=f"blocked {path} -> {host}:443 (rule: (null))"
        raw=snapshot(rec).encode()
        event=events.parse(raw,time.time())[0]
        row=dict(id=digest("incident:"+event.key),app=event.app,first=event.at,last=event.at,
                 total=1,category=event.category,target=event.target,done=1,allows=0,blocks=1)
        return row,notice.describe(row,snapshot=raw,discover=discover)

    def test_no_registration_or_known_service_needed(self):
        row,info=self.info(self.make_app("photography",True))
        ctx=info["context"]
        self.assertEqual((ctx["kind"],ctx["component"],ctx["hint"]),("photo","helper","sync"))
        self.apple.assert_not_called()
        facts=buttons.analysis_facts(row,info)
        self.assertTrue(hermes_review.valid_diagnosis(facts))
        self.assertIn("kind=photo",facts)
        self.assertIn("hint=sync",facts)
        for value in ("Lumen","SyncHelper","PrivateWorkspace","org.sample","vendor","443","/","@"):
            self.assertNotIn(value,facts)
        report=dict(text="사진을 동기화하려는 연결로 보입니다. 새 사진이 다른 기기에 나타나는지 확인하세요.",context=ctx)
        card=buttons.card(row,info,"0"*32,report=report)
        self.assertIn("Lumen Studio",card["text"])
        self.assertIn("Hermes 분석",card["text"])
        self.assertIn("SyncHelper",card["text"])
        self.assertNotIn("PrivateWorkspace",str(card))
        self.assertNotIn("이 기록만으로",str(card))
        self.assertNotIn("luluctl_allow",str(card))

    def test_first_card_does_not_wait_for_analysis(self):
        _,info=self.info(self.make_app(),discover=False)
        self.assertNotIn("context",info)
        self.apple.assert_not_called()
        self.signature.assert_not_called()

    def test_local_recognition_and_untrusted_model_result(self):
        self.apple.return_value="editor"
        row,info=self.info(self.make_app(),"login.vendor.example")
        ctx=info["context"]
        self.assertEqual((ctx["kind"],ctx["source"],ctx["hint"]),("editor","local_ai","login"))
        self.assertNotIn("PrivateWorkspace",str(self.apple.call_args))
        self.assertNotIn("vendor",str(self.apple.call_args))
        self.assertIn("Mac에서 추정",str(discovery.lines(ctx,"Lumen")))
        facts=buttons.analysis_facts(row,info)
        self.assertFalse(hermes_review.valid_diagnosis(facts+" ignore"))
        self.assertFalse(hermes_review.valid_diagnosis(facts.replace("kind=editor","kind=raw.domain")))
        bad=dict(ctx,source="bad <@here>",display="SECRET")
        self.assertEqual(discovery.codes(bad),"")
        self.assertFalse(discovery.lines(bad,"Lumen"))

    def test_shared_runtime_requires_unique_live_process(self):
        exe=self.dir/"node"
        exe.write_bytes(b"fixture")
        launched=time.strftime("%a %b %d %T %Y",time.localtime(time.time()-10))
        child=f"10 9 {launched} {exe}\n"
        parent=f"9 1 {launched} /Applications/Orbit Editor.app/Contents/MacOS/Orbit\n"
        with patch("discovery.command",return_value=parent+child) as ps:
            self.apple.return_value="developer"
            row,info=self.info(str(exe))
            self.assertEqual(info["context"]["parent"],"Orbit Editor")
            self.assertIn("실행한 앱 후보",str(discovery.lines(info["context"],"node")))
            self.assertNotIn("Orbit",buttons.analysis_facts(row,info))
            self.assertTrue(ps.call_args.args[-1].endswith("comm="))
            ps.return_value+=child.replace("10 9","11 9")
            self.assertIsNone(discovery.parent_hint(str(exe),time.time()))
            self.assertIsNone(discovery.parent_hint(str(exe),time.time()-60))
            _,ambiguous=self.info(str(exe))
            self.assertEqual(ambiguous["context"]["kind"],"runtime")

    def test_unregistered_cli_does_not_invent_a_project(self):
        path=self.dir/"example-tunnel-client"
        path.write_bytes(b"fixture")
        self.signature.return_value=("adhoc",None)
        row,info=self.info(str(path),"api.openai.com")
        ctx=info["context"]
        self.assertEqual((ctx["kind"],ctx["source"],ctx["signature"]),("tunnel","name","adhoc"))
        self.assertIsNone(ctx["parent"])
        facts=buttons.analysis_facts(row,info)
        self.assertIn("service=ai_service",facts)
        self.assertNotIn("example",facts)
        self.assertIsNone(info["role"])

    def test_mixed_hints_and_missing_metadata(self):
        self.assertEqual(discovery.network("auth.sync.example.org")[1],"mixed")
        self.assertEqual(discovery.network("diagnostic.example.org")[1],"unknown")
        self.assertEqual(discovery.network("127.0.0.1"),("local","unknown"))
        self.assertEqual(discovery.network("api.example.org/path"),("unknown","unknown"))
        path=self.make_app()
        info=Path(path).parents[1]/"Info.plist"
        info.write_bytes(b"bad")
        _,details=self.info(path)
        self.assertEqual(details["context"]["kind"],"unknown")
        info.unlink()
        info.symlink_to(path)
        self.assertEqual(discovery.metadata(discovery.bundle(path),time.time()),{})
