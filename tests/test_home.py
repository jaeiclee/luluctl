import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

import test_services as svc
from test_cli import CLI
from test_grants import first_contact
sys.path.insert(0,CLI)
import byok,decision,eligibility,homelab,monitor,triage,studio
from common import Problem
sys.path.pop(0)

HOST="192.168.9.20"
PORT="18443"
ITEM=dict(host=HOST,port=PORT,server="local",container="example-app",project="example",
          service="app",target="8443",role="api",formula="none")


class Home(unittest.TestCase):
    def setUp(self):
        t=self.t=svc.Service("test_single_new_app_and_no_replay")
        self.addCleanup(t.doCleanups)
        t.setUp()
        monitor.atomic(homelab.location(),json.dumps([ITEM]))
        self.client=self.enterContext(patch("homelab.client",return_value=(svc.KEY,"stamp")))
        self.binding=self.enterContext(patch("homelab.binding",return_value="live"))

    def incident(self,host=HOST,port=PORT,kind=4):
        t=self.t
        t.raw=first_contact(t.at,endpointAddr=host,endpointHost=host,endpointPort=port,type=kind)
        t.file.write_bytes(t.raw)
        return t.add(host,port=port)

    def test_local_service_lifecycle(self):
        t=self.t
        ident=self.incident()
        self.assertEqual(t.state(ident),"service_pending")
        self.assertEqual(t.vote.call_args.args[1],"service_home_api")
        t.poll()
        self.assertEqual(t.state(ident),"service_allowed")
        self.assertEqual(t.actions,["add","reload","open"])
        grant,=[r for r in eligibility.decode(t.file.read_bytes()) if r["action"]]
        self.assertEqual((grant["endpointAddr"],grant["endpointPort"]),(HOST,PORT))
        t.send.assert_not_called()

    def test_container_replaced_during_notice(self):
        ident=self.incident()
        self.binding.return_value="new"
        self.t.poll()
        self.assertEqual(self.t.state(ident),"ask")
        self.t.kill.assert_not_called()

    def test_runtime_mismatch(self):
        self.client.side_effect=Problem("unknown_client")
        self.assertEqual(self.t.state(self.incident()),"ask")
        self.binding.assert_not_called()

    def test_unregistered_port(self):
        self.assertEqual(self.t.state(self.incident(port="18444")),"ask")
        self.binding.assert_not_called()

    def test_manual_block(self):
        self.assertEqual(self.t.state(self.incident(kind=3)),"ask")
        self.t.kill.assert_not_called()

    def test_veto(self):
        self.t.vote.return_value=("decider-4b","review")
        self.assertEqual(self.t.state(self.incident()),"ask")
        self.t.kill.assert_not_called()

    def test_private_is_still_denied_to_normal_grants(self):
        with self.assertRaises(Problem):
            eligibility.endpoint(HOST+":"+PORT,grant=True)
        for peer in ("127.0.0.1:18443","8.8.8.8:18443",HOST+":22",HOST+":*",HOST+":018443"):
            with self.assertRaises(Problem):
                eligibility.local_endpoint(peer)

    def test_inventory_tamper_and_ambiguity(self):
        p=homelab.location()
        p.chmod(0o644)
        with self.assertRaises(Problem):
            homelab.inventory()
        monitor.atomic(p,json.dumps([ITEM,ITEM]))
        with self.assertRaises(Problem):
            homelab.inventory()

    def test_actual_port_binding_and_health_required(self):
        data=dict(Name="/example-app",Id="a"*64,State=dict(Running=True,Health=dict(Status="healthy")),
                  Config=dict(Labels={"com.docker.compose.project":"example","com.docker.compose.service":"app"}),
                  NetworkSettings=dict(Ports={"8443/tcp":[dict(HostIp=HOST,HostPort=PORT)]}))
        self.assertTrue(homelab.check_container(ITEM,data))
        for changed in (dict(port="3000"),dict(service="other"),dict(host="0.0.0.0")):
            with self.assertRaises(Problem):
                homelab.check_container(dict(ITEM,**changed),data)
        data["State"]["Health"]["Status"]="starting"
        with self.assertRaises(Problem):
            homelab.check_container(ITEM,data)


class Provider(unittest.TestCase):
    def test_helper_includes_setup_and_two_independent_transport_budgets(self):
        cfg=dict(host="local-model",model="auto")
        with patch("subprocess.run",side_effect=decision.subprocess.TimeoutExpired([],1)) as run:
            with self.assertRaises(Problem):
                decision.isolated(cfg,("unknown",False,"other","unknown"),lambda x:None)
            self.assertEqual(run.call_args.kwargs["timeout"],2+2*decision.preferences.read()["timeout_ms"]/1000)

    def test_byok_only_and_closed_facts(self):
        body=dict(provider="OpenAI",model=byok.MODEL,usage=dict(is_byok=True),
                  choices=[dict(finish_reason="stop",message=dict(content='{"choice":"expected"}'))])
        with patch("http.client.HTTPSConnection") as connect:
            response=connect.return_value.getresponse.return_value
            response.status=200
            response.read.return_value=json.dumps(body)
            args=("fake","service_home_api",False,"developer","verified")
            self.assertEqual(byok.infer(*args),"expected")
            payload=json.loads(connect.return_value.request.call_args.args[2])
            self.assertEqual(payload["provider"],dict(only=["openai"],allow_fallbacks=False,data_collection="deny"))
            for field in (HOST,PORT,svc.PATH,svc.HOST,"fake"):
                self.assertNotIn(field,str(payload))
            for change in (dict(usage={}),dict(usage=dict(is_byok=False)),dict(provider="shared")):
                response.read.return_value=json.dumps(dict(body,**change))
                with self.assertRaises(Problem):
                    byok.infer(*args)
            connect.reset_mock()
            with self.assertRaises(Problem):
                byok.infer("fake","service_home_api",False,svc.PATH,"verified")
            connect.assert_not_called()

    def test_no_remote_override_or_retry(self):
        cfg=dict(apple=True,decision=dict(host="local-model",model="auto"))
        facts=(cfg,"service_home_web",False,"browser","verified")
        with patch("triage.settings",return_value=cfg),patch("byok.pin",return_value="active"), \
             patch("byok.call",return_value="choice expected") as send:
            for issue,vote in (("inference/model_timeout","failed"),
                               ("inventory/model_auth,local/unavailable","failed"),
                               ("inference/model_timeout,local/unavailable","review")):
                self.assertEqual(byok.fallback(*facts,"unavailable",vote,dict(issues=issue))[1],vote)
            send.assert_not_called()
            trace=dict(issues="inference/model_timeout,local/unavailable",elapsed_ms=1000)
            self.assertEqual(byok.fallback(*facts,"unavailable","failed",trace),(byok.NAME,"expected"))
            send.assert_called_once()
