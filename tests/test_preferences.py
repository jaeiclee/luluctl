"""Run the actual CLI against private state, without model calls or live firewall actions."""
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from test_cli import CLI
from test_home import ITEM
import test_services as suite
sys.path.insert(0,CLI)
import byok,decision,homelab,preferences,triage
sys.path.pop(0)


class Settings(unittest.TestCase):
    def setUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))

    def cli(self,*args,code=0):
        proc=subprocess.run([CLI,*args],capture_output=True,text=True,timeout=6,
                            env=dict(os.environ,HOME=str(self.root),LULUCTL_MODEL_KEY="NOT_A_REAL_KEY"))
        self.assertEqual(proc.returncode,code,proc.stderr)
        self.assertNotIn("NOT_A_REAL_KEY",proc.stdout+proc.stderr)
        return json.loads(proc.stdout if not code else proc.stderr)

    def test_update_reset_and_owner_only_permissions(self):
        defaults=self.cli("config","show")["policy"]
        self.cli("config","set","--home","review","--unknown","ask","--diagnostics","ask")
        out=self.cli("config","set","--internet","review","--notice-seconds","12",
                     "--fallback","off","--timeout-ms","1650")
        self.assertEqual(out["policy"],dict(defaults,home="review",internet="review",unknown="ask",
                         diagnostics="ask",notice_seconds=12,fallback="off",timeout_ms=1650))
        self.cli("config","set","--timeout-ms","-4",code=2)
        self.cli("config","set","--notice-seconds","0",code=2)
        self.assertEqual(self.cli("config","show"),out)
        self.assertEqual(self.cli("config","reset")["policy"],defaults)
        path=self.root/"Library/Application Support/luluctl/policy.json"
        self.assertEqual(path.stat().st_mode & 0o777,0o600)
        path.chmod(0o644)
        self.cli("config","show",code=2)

    def test_endpoint_or_profile(self):
        self.cli("model","configure","--endpoint","https://127.0.0.1:4242/v1","--model","vendor/tiny")
        cfg=self.cli("config","show")["model"]
        self.assertEqual((cfg["model"],cfg["host"],cfg["port"],cfg["tls"]),("vendor/tiny","127.0.0.1",4242,True))
        for url in ("http://test@127.0.0.1/v1","http://8.8.8.8/v1","http://127.0.0.1/v1?q=1",
                    "https://example.com/v1","file:///v1"):
            self.cli("model","configure","--endpoint",url,code=2)
        self.assertEqual(self.cli("config","show")["model"],cfg)
        self.cli("model","configure","--profile","lab-model")
        self.assertEqual(self.cli("config","show")["model"]["host"],"lab-model")
        self.cli("model","configure","--host","lab-model",code=2)

    def test_inventory_lifecycle(self):
        def run(*args,code=0):
            with patch("sys.argv",[CLI,"services",*args]),patch("triage.STATE",self.root), \
                    patch("sys.stdout",new_callable=io.StringIO) as out, \
                    patch("sys.stderr",new_callable=io.StringIO),self.assertRaises(SystemExit) as done:
                runpy.run_path(CLI,run_name="__main__")
            self.assertEqual(done.exception.code or 0,code)
            if not code:return json.loads(out.getvalue())["services"]
        add=("add","--server",ITEM["server"],"--container",ITEM["container"],"--role","web","--port",ITEM["port"])
        with patch("byok.call",return_value=json.dumps([ITEM])):
            self.assertEqual(len(run("discover","--server",ITEM["server"])),1)
            self.assertEqual(run("list"),[])
            entry,=run(*add)
            self.assertEqual(entry["role"],"web")
            run(*add,code=2)
            run("remove","bogus",code=2)
            self.assertEqual(run("list"),[entry])
            self.assertEqual(run("remove",entry["id"]),[])
        with patch("byok.call",return_value=""):
            run(*add,code=2)
        self.assertEqual(run("list"),[])

    def test_no_fallback_overrides_policy(self):
        cfg=dict(apple=True,decision=dict(host="lab",model="auto"),policy=dict(preferences.DEFAULTS,fallback="off"))
        trace=dict(issues="inference/model_timeout",elapsed_ms=1000)
        with patch("triage.run") as helpers:
            self.assertEqual(decision.fallback_service(cfg,"service_registry",False,"developer",
                             "unavailable","failed",trace),("unavailable","failed"))
            self.assertFalse(decision.service_model(cfg,"apple-service"))
            self.assertFalse(decision.service_model(cfg,byok.NAME))
            helpers.assert_not_called()

    def test_policy_forces_review_despite_positive_vote(self):
        t=suite.Service("test_single_new_app_and_no_replay")
        self.addCleanup(t.doCleanups)
        t.setUp()
        t.cfg["policy"]=dict(preferences.DEFAULTS,internet="review")
        self.assertEqual(t.state(t.add()),"ask")
        t.poll()
        t.notice.assert_not_called()
        t.kill.assert_not_called()
