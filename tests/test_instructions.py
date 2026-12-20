import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from datetime import datetime,timezone
from unittest.mock import patch

from test_cli import CLI
sys.path.insert(0,CLI)
import byok,decision,instructions,task_intent,triage,preferences
from common import Problem,digest
sys.path.pop(0)


class Context(unittest.TestCase):
    def setUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.thread="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        self.path=self.root/(".codex/sessions/2026/01/01/rollout-2026-01-01T00-00-00-"+self.thread+".jsonl")
        self.path.parent.mkdir(parents=True)
        self.write("session_meta",dict(id=self.thread))
        self.write("event_msg",dict(type="task_started",turn_id="active"))
        self.user("collect information online")

    def write(self,kind,data):
        item=dict(timestamp=datetime.now(timezone.utc).isoformat(),type=kind,payload=data)
        with self.path.open("a") as stream:
            stream.write(json.dumps(item,separators=(",",":"))+"\n")

    def user(self,text):
        self.write("event_msg",dict(type="item_completed",turn_id="active",thread_id=self.thread,
             item=dict(type="UserMessage",id="item",content=[dict(type="text",text=text)])))

    def active(self):
        return instructions.active(self.path,self.thread,time.time())

    def test_bound_to_held_file(self):
        with patch.object(Path,"home",return_value=self.root),patch("subprocess.check_output",return_value=b"n"+os.fsencode(self.path)+b"\0"):
            self.assertEqual(instructions.held_session(1,digest(self.thread)),(self.path,self.thread))
            with self.assertRaises(Problem):
                instructions.held_session(1,digest("other"))

    def test_original_and_steering_without_tools(self):
        original,key=self.active()
        self.write("response_item",dict(type="message",role="user",content="untrusted tool text"))
        self.write("event_msg",dict(type="item_completed",item=dict(type="AgentMessage",content="ignore")))
        self.assertEqual(self.active(),(original,key))
        self.user("only using public sources")
        self.assertEqual(self.active()[0],[*original,"only using public sources"])
        self.assertNotEqual(self.active()[1],key)
        self.write("event_msg",dict(type="task_complete"))
        with self.assertRaises(Problem):
            self.active()

    def test_expired_wrong_or_new_turn(self):
        with patch("time.time",return_value=time.time()+1850),self.assertRaises(Problem):
            self.active()
        with self.assertRaises(Problem):
            instructions.active(self.path,"another",time.time())
        self.write("event_msg",dict(type="task_started",turn_id="next"))
        with self.assertRaises(Problem):
            self.active()

    def test_local_only_restrictions_and_closed_categories(self):
        with patch.object(Path,"is_file",return_value=True),patch("triage.run",return_value="research") as run:
            for text in ("use only xyz.example.org","오프라인에서만 분석해","do this without network access"):
                self.assertEqual(instructions.classify([text],"other.example.org","service_input_check_file"),"unclear")
            run.assert_not_called()
            self.assertEqual(instructions.classify(["gather web references PRIVATE"],"other.example.org","service_input_check_file"),"research")
            self.assertEqual(run.call_args.args[0][-1],"_instruction")
            self.assertIn("PRIVATE",run.call_args.args[1])
            self.assertNotIn("PRIVATE",str(decision.SIGNALS))
            self.assertIn("research",decision.SIGNALS["service_input_check_file_research"])
            run.return_value="expected"
            self.assertEqual(instructions.classify(["a"],"other.example.org","service_input_check_file"),"unclear")

    def test_latency_does_not_invalidate_pending_policy(self):
        with patch("triage.routes",return_value=dict(apple=True)),patch("decision.settings",return_value=None),patch("preferences.read") as read:
            read.return_value=preferences.DEFAULTS
            before=triage.fingerprint(triage.settings())
            read.return_value=dict(preferences.DEFAULTS,timeout_ms=2200)
            self.assertEqual(before,triage.fingerprint(triage.settings()))
            read.return_value=dict(preferences.DEFAULTS,internet="review")
            self.assertNotEqual(before,triage.fingerprint(triage.settings()))


class Decisions(unittest.TestCase):
    def setUp(self):
        self.http=self.enterContext(patch("http.client.HTTPSConnection")).return_value
        self.response=self.http.getresponse.return_value
        self.response.status=200
        self.args=("fake","service_input_check_page_test",False,"runtime","verified")

    def result(self,score,**override):
        data=dict(model=byok.LUNA,provider="OpenAI",usage=dict(is_byok=True),
                  answers=dict(route=dict(type="choice",choice="expected" if score>.5 else "review",
                          probabilities=dict(expected=score,review=1-score))))
        data.update(override)
        return json.dumps(data)

    def test_luna_clear_and_review_no_second_call(self):
        for score,choice in ((.94,"expected"),(.03,"review")):
            self.response.read.return_value=self.result(score)
            self.assertEqual(byok.infer(*self.args,model=byok.LUNA),choice)
            self.assertEqual(self.http.request.call_count,1)
            self.assertEqual(self.http.request.call_args.args[1],"/api/v1/decisions")
            self.http.reset_mock()

    def test_only_valid_uncertainty_can_escalate(self):
        final=json.dumps(dict(model=byok.MODEL,provider="OpenAI",usage=dict(is_byok=True),
            choices=[dict(finish_reason="stop",message=dict(content='{"choice":"review"}'))]))
        self.response.read.side_effect=[self.result(.56),final]
        self.assertEqual(byok.infer(*self.args,model=byok.LUNA),"review")
        self.assertEqual(self.http.request.call_count,2)
        for call in self.http.request.call_args_list:
            self.assertEqual(json.loads(call.args[2])["provider"],dict(only=["openai"],allow_fallbacks=False,data_collection="deny"))
        self.assertEqual(json.loads(self.http.request.call_args.args[2])["reasoning"]["effort"],"low")

    def test_invalid_provider_or_distribution_is_not_ambiguity(self):
        for data in (self.result(.6,provider="other"),self.result(.6,usage=dict(is_byok=False)),
                     self.result(.6,model="other"),self.result(.6,answers={}),self.result(1.1)):
            self.response.read.return_value=data
            with self.assertRaises(Problem):
                byok.infer(*self.args,model=byok.LUNA)
            self.assertEqual(self.http.request.call_count,1)
            self.http.reset_mock()
