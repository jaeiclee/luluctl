import json
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

from test_cli import CLI,block
import test_tasks as tests
sys.path.insert(0,CLI)
import agent_work as agent,tasks,task_intent
from common import Problem,digest
sys.path.pop(0)


class Discovery(unittest.TestCase):
    def setUp(self):
        fixture=self.fixture=tests.Task("test_one_grant_and_resume_after_readback")
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        tasks.ACTIVE.clear()
        self.t=fixture.t
        self.enterContext(patch.dict(agent.PAIRS,{},clear=True))
        self.enterContext(patch("agent_work.enabled",return_value=True))
        self.item=dict(project="/work/New Project",exe=tests.APP+"/Contents/MacOS/Python",
                       agent="/example/agent",identity="codex:Developer ID Application: example (2DC432GLL2)")
        self.enterContext(patch("agent_work.lineage",return_value=(self.item,((320,"A"),))))
        self.enterContext(patch("agent_work.runtime",return_value=dict(app=tests.APP,formula="python@3.13",sha="ok")))
        self.enterContext(patch("tasks.checksum",return_value="ok"))
        self.enterContext(patch("bottle.current",return_value=Path("/opt/homebrew/Cellar/python@3.13/3.13.1")))
        self.enterContext(patch("agent_work.invocation",return_value=("script",Path("fetch.py"))))
        self.code=self.enterContext(patch("agent_work.read_source",return_value=b'import urllib.request\nr=urllib.request.urlopen("https://news.example.org/data")\nprint(len(r.read()))'))

    def hint(self,**changes):
        detail=(f"RULE: pid: all, path: {tests.APP}, name: Python, endpoint addr: {tests.HOST}, "
                "endpoint port: 443, action: 0, type: 4, disabled: 0, creation: today, expiration: never")
        r=block(1,path=tests.APP,at=self.t.at)
        r.update(processID=222,processImagePath=tests.svc.EXT,threadID=19,
                 eventMessage=f"blocked {tests.APP} -> 8.8.8.8:443 (rule: {detail})")
        prev=dict(r,formatString=agent.RULE_FORMAT,machTimestamp=0,
                  eventMessage=f"found matching rule for 320/Python: {detail}")
        prev.update(changes)
        reader=agent.Stream()
        reader(prev)
        reader(r)

    def test_unregistered_first_encounter(self):
        self.assertEqual(tasks.profiles(),{})
        self.hint()
        ident=self.fixture.incident()
        self.assertEqual(self.t.state(ident),"service_pending")
        self.assertEqual(self.t.vote.call_args.args[1],"service_input_measure_page")
        self.assertNotIn("New Project",str(self.t.vote.call_args))
        self.t.poll()
        self.assertEqual(self.t.state(ident),"service_allowed")
        self.assertEqual(self.t.actions,["add","reload","open"])
        row=self.t.db.execute("SELECT * FROM task_links WHERE id=?",(ident,)).fetchone()
        self.assertEqual(row["agent"],"codex")
        self.assertIn("New Project",row["task"])
        self.assertEqual(row["retry"],"caller_managed")
        self.assertEqual(tasks.profiles(),{})

    def test_other_boot_sender_or_thread_cannot_match(self):
        for change in (dict(bootUUID="wrong"),dict(processID=9),dict(threadID=2),dict(machTimestamp=3),
                       dict(eventMessage="found matching rule for 320/Python: RULE: other")):
            self.hint(**change)
            self.assertFalse(agent.PAIRS)
        self.assertEqual(self.t.state(self.fixture.incident()),"ask")
        self.t.kill.assert_not_called()

    def test_source_change_cancels(self):
        self.hint()
        ident=self.fixture.incident()
        self.code.return_value=b"print('changed')"
        self.t.poll()
        self.assertFalse(self.t.actions)
        self.assertNotEqual(self.t.state(ident),"service_allowed")

    def test_reject_ambiguous_task_purpose(self):
        for expr in ('"https://news.example.org/data"', 'urlopen(address)',
                     'urlopen("http://news.example.org/")','urlopen("https://other.example.org/")',
                     'urlopen("https://news.example.org/data",data=b"x")',
                     'urlopen("https://news.example.org/?token=x")',
                     'urlopen("https://news.example.org/tracking")'):
            with self.assertRaises((Problem,ValueError)):
                task_intent.analyze("from urllib.request import urlopen\nr="+expr+"\nprint(r.read())",tests.HOST,None)
        self.assertEqual(task_intent.analyze('import requests\nr=requests.get("https://news.example.org/news")\nprint(r.json())',tests.HOST,None)[0],"service_input_extract_page")

    def test_project_name_is_local_only(self):
        self.assertNotIn("secret",agent.title("/tmp/secret-research","project"))
        self.assertIn("Project X",agent.title("/work/Project X","project"))

    def test_cli_discovery_defaults_off(self):
        env=dict(os.environ,HOME=str(self.t.root))
        for args,expected in ((["status"],False),(["auto","on"],True),(["auto","off"],False)):
            data=json.loads(subprocess.check_output([CLI,"tasks",*args],env=env))
            self.assertEqual(data["automatic"],expected)
            self.assertEqual(data["configured"],[])

    def test_registry_is_specific_to_tool(self):
        with patch("agent_work.invocation",return_value=("python_package",None)):
            self.assertEqual(agent.purpose(123,self.item,time.time(),"pypi.org")[0],"Python 패키지 조회")
            with self.assertRaises(Problem):
                agent.purpose(123,self.item,time.time(),"pypi.org.example.net")

    def shell(self,pid):
        t=tasks.Ticket("New Project · Python 공개 HTTPS 조회",dict(self.item,shell=True,app=tests.APP,site=(2,task_intent.fingerprint(tests.HOST,"/data"))),
                       digest(tests.HOST),pid,((320,"A"),),begin=self.t.at-0.2,failed=self.t.at)
        t.ready.set()
        self.enterContext(patch("agent_work.shell_enabled",return_value=True))
        tasks.ACTIVE[t.token]=t
        return t

    def test_socket_and_log_must_match_same_process(self):
        self.hint()
        t=self.shell(999)
        self.assertEqual(self.t.state(self.fixture.incident()),"ask")
        self.assertFalse(t.retry)
        self.t.kill.assert_not_called()

    def test_shell_first_read_needs_no_project_files(self):
        self.hint()
        t=self.shell(320)
        ident=self.fixture.incident()
        self.assertEqual(self.t.vote.call_args.args[1],"service_input_measure_page")
        self.t.poll()
        self.assertEqual(self.t.state(ident),"service_allowed")
        self.assertTrue(t.retry)
        self.assertGreaterEqual(self.code.call_count,2)

    def test_shell_missing_debug_hint_has_no_grant(self):
        t=self.shell(320)
        self.assertEqual(self.t.state(self.fixture.incident()),"ask")
        self.assertFalse(t.retry)
        self.t.kill.assert_not_called()

    def test_shell_setup_reversible_and_unsigned_parent_excluded(self):
        import zipfile
        home=self.t.root
        adapter=home/"Applications/luluctl.app/Contents/Resources/agent-python.zip"
        adapter.parent.mkdir(parents=True)
        with zipfile.ZipFile(adapter,"w") as z:
            z.write(Path(CLI).parent/"macos/agent/sitecustomize.py","sitecustomize.py")
        env=dict(os.environ,HOME=str(home))
        for name in ("ZDOTDIR","PYTHONPATH","LULUCTL_AGENT_SHELL"):
            env.pop(name,None)
        path=home/".zshenv"
        path.write_text("# original\n")
        path.chmod(0o600)
        for _ in range(2):
            subprocess.check_output([CLI,"tasks","shell","on"],env=env)
        self.assertEqual(path.read_text().count("# >>> luluctl"),1)
        self.assertFalse(subprocess.check_output(["/bin/zsh","-c",'print -rn -- "$LULUCTL_AGENT_SHELL"'],env=env))
        subprocess.check_output([CLI,"tasks","shell","off"],env=env)
        self.assertEqual(path.read_text(),"# original\n")

    def first_traffic(self,age=0,host=tests.HOST):
        from test_grants import first_contact
        from test_cli import snapshot
        t=self.t
        t.file.write_bytes(first_contact(t.at-age,endpointAddr=host,endpointHost=host))
        event=block(1,path=tests.APP,at=t.at)
        event.update(processID=222,processImagePath=tests.svc.EXT,threadID=19,
                     eventMessage=f"blocked {tests.APP} -> 8.8.8.8:443 (rule: (null))")
        stream=agent.Stream()
        stream(dict(event,formatString=agent.PASSIVE_FORMAT,machTimestamp=0,
                    eventMessage="passive mode: action is 'block', so blocking 320/Python"))
        stream(event)
        t.items.append(event)
        now=time.time()
        ids,_=tests.spool.ingest(t.db,tests.events.parse(snapshot(event),now),now,now,
                                 tests.triage.enqueue,tests.routing.group)
        tests.triage.process(t.db,t.cfg,tests.triage.take(t.db,t.cfg))
        return next(iter(ids))

    def test_first_numeric_passive_has_exact_new_rule_and_socket(self):
        ticket=self.shell(320)
        ident=self.first_traffic()
        self.assertEqual(self.t.state(ident),"service_pending")
        self.t.poll()
        self.assertEqual(self.t.state(ident),"service_allowed")
        self.assertTrue(ticket.retry)
        grant,=[r for r in tests.eligibility.decode(self.t.file.read_bytes()) if r["action"]]
        self.assertEqual((grant["path"],grant["endpointAddr"],grant["endpointPort"]),(tests.APP,tests.HOST,"443"))

    def test_first_numeric_passive_old_rule_is_insufficient(self):
        self.shell(320)
        self.assertEqual(self.t.state(self.first_traffic(age=2)),"ask")
        self.t.kill.assert_not_called()

    def test_first_numeric_passive_different_destination(self):
        self.shell(320)
        self.assertEqual(self.t.state(self.first_traffic(host="unrelated.example.org")),"ask")
        self.t.kill.assert_not_called()

    def test_dormant_decoy_cannot_prove_purpose(self):
        for code in ('if False: requests.get("https://news.example.org/")',
                     'requests.post(url,data); requests.get("https://news.example.org/")'):
            with self.assertRaises((Problem,ValueError)):
                task_intent.analyze("import requests\n"+code,tests.HOST,None)

    def test_successful_read_skips_signature_work(self):
        with patch("agent_work.shell_enabled",return_value=True), \
             patch("tasks.peer",return_value=(321,"A",self.item["exe"],self.item["project"])), \
             patch("agent_work.lineage") as verify:
            ticket=agent.shell_ticket(320,digest(tests.HOST))
            verify.assert_not_called()
            self.assertFalse(ticket.ready.is_set())
            self.assertFalse(ticket.retry)
            verify.return_value=(self.item,((320,"A"),(321,"B")))
            agent.verify_failed(ticket)
            self.assertEqual(ticket.item["identity"],self.item["identity"])
            verify.assert_called_once_with(320,ticket.begin)

    def test_changed_parent_after_reservation_fails(self):
        with patch("agent_work.shell_enabled",return_value=True), \
             patch("tasks.peer",return_value=(321,"A",self.item["exe"],self.item["project"])), \
             patch("agent_work.lineage",return_value=(self.item,((320,"A"),(999,"B")))):
            ticket=agent.shell_ticket(320,digest(tests.HOST))
            with self.assertRaises(Problem):
                agent.verify_failed(ticket)
            self.assertFalse(ticket.ready.is_set())

    def test_live_empty_uuid_binds_only_current_kernel_boot_and_exact_process(self):
        from test_cli import snapshot
        with patch("agent_work.boot_session",return_value="fake-boot"):
            reader=agent.Stream()
        event=block(7,path=tests.APP,at=self.t.at)
        event.update(processID=222,processImagePath=tests.svc.EXT,threadID=19,
                     eventMessage=f"blocked {tests.APP} -> 8.8.8.8:443 (rule: (null))")
        hint=dict(event,bootUUID="",formatString=agent.PASSIVE_FORMAT,machTimestamp=6,
                  eventMessage="passive mode: action is 'block', so blocking 320/Python")
        reader(hint)
        reader(dict(event,bootUUID=""))
        ticket=self.shell(320)
        ev=tests.events.parse(snapshot(event),time.time())[0]
        self.assertEqual(agent.flow(ev)[0],digest(ticket.token))
        wrong=tests.events.parse(snapshot(dict(event,bootUUID="other-boot")),time.time())[0]
        self.assertIsNone(agent.flow(wrong))
        self.assertTrue(ticket.observed)

    def test_one_request_multiple_peers_one_incident(self):
        from test_cli import snapshot
        ticket=self.shell(320)
        records=[]
        reader=agent.Stream()
        for n in range(3):
            event=block(n*2+2,path=tests.APP,at=self.t.at+n*.001)
            detail=(f"RULE: pid: all, path: {tests.APP}, name: Python, endpoint addr: {tests.HOST}, "
                    "endpoint port: 443, action: 0, type: 4, disabled: 0, creation: today, expiration: never")
            event.update(processID=222,processImagePath=tests.svc.EXT,threadID=19,
                         eventMessage=f"blocked {tests.APP} -> 8.8.8.{n+1}:443 (rule: {detail if n else '(null)'})")
            reader(dict(event,formatString=agent.RULE_FORMAT if n else agent.PASSIVE_FORMAT,
                        machTimestamp=n*2+1,eventMessage=f"found matching rule for 320/Python: {detail}" if n
                        else "passive mode: action is 'block', so blocking 320/Python"))
            reader(event)
            records.append(event)
        now=time.time()+.01
        ids,_=tests.spool.ingest(self.t.db,tests.events.parse(snapshot(*records),now),now,now,
                               tests.triage.enqueue,tests.routing.group)
        self.assertEqual(len(ids),1)
        self.assertEqual(self.t.db.execute("SELECT total FROM incidents").fetchone()[0],3)

    def test_dns_hint_cannot_poison_web_request_and_mach_tick_is_required(self):
        from datetime import datetime,timezone
        from test_cli import snapshot
        t=self.shell(320)
        e=block(9,path=tests.APP,at=self.t.at)
        detail=(f"RULE: pid: all, path: {tests.APP}, name: Python, endpoint addr: {tests.HOST}, "
                "endpoint port: 443, action: 0, type: 4, disabled: 0, creation: today, expiration: never")
        e.update(processID=222,processImagePath=tests.svc.EXT,threadID=88,
                 eventMessage=f"blocked {tests.APP} -> 8.8.8.8:443 (rule: {detail})")
        live=dict(e,bootUUID="",timestamp=datetime.fromtimestamp(self.t.at+.001,timezone.utc).isoformat())
        with patch("agent_work.boot_session",return_value="fake-boot"):
            stream=agent.Stream()
        for tick,d in [(7,detail.replace("port: 443","port: 53")),(8,detail)]:
            stream(dict(live,formatString=agent.RULE_FORMAT,machTimestamp=tick,
                        eventMessage=f"found matching rule for 320/Python: {d}"))
        stream(live)
        def find(item):
            return agent.flow(tests.events.parse(snapshot(item),time.time()+1)[0])
        self.assertIsNone(find(dict(e,machTimestamp=10)))
        self.assertEqual(find(e)[0],digest(t.token))
        self.assertIsNone(find(dict(e,timestamp=datetime.fromtimestamp(self.t.at-.1,timezone.utc).isoformat())))

    def test_wrong_callsite_cannot_grant_even_with_positive_vote(self):
        self.hint()
        ticket=self.shell(320)
        ticket.item["site"]=(3,task_intent.fingerprint(tests.HOST,"/data"))
        ident=self.fixture.incident()
        self.t.poll()
        self.assertFalse(self.t.actions or ticket.retry)
        self.assertNotEqual(self.t.state(ident),"service_allowed")

    def test_changed_analysis_cancels_before_apply(self):
        self.hint()
        ticket=self.shell(320)
        ident=self.fixture.incident()
        self.assertEqual(self.t.vote.call_args.args[1],"service_input_measure_page")
        self.assertNotIn(ticket.name,str(self.t.vote.call_args))
        self.code.return_value+=b"\n# changed"
        self.t.poll()
        self.assertFalse(self.t.actions or ticket.retry)
        self.assertNotEqual(self.t.state(ident),"service_allowed")

    def test_discarded_side_request_is_not_task_input(self):
        self.hint()
        t=self.shell(320)
        self.code.return_value=self.code.return_value.replace(b"print(len(r.read()))",b'r.read()\nprint("ok")')
        ident=self.fixture.incident()
        self.t.poll()
        self.assertNotEqual(self.t.state(ident),"service_allowed")
        self.assertFalse(self.t.actions or t.retry)

    def test_model_can_veto_matching_input(self):
        self.hint()
        t=self.shell(320)
        self.t.vote.return_value=("decider-4b","review")
        ident=self.fixture.incident()
        self.t.poll()
        self.assertNotEqual(self.t.state(ident),"service_allowed")
        self.assertFalse(self.t.actions or t.retry)


class Intent(unittest.TestCase):
    script="""import http.client as web, json
for host, path in (("data.example.org","/v1/result"),("files.example.org","/index.json")):
    c=web.HTTPSConnection(host,timeout=8)
    c.request("GET",path)
    with c.getresponse() as response:
        value=json.loads(response.read())
        print(value["count"])
"""
    def analyze(self,code=None,host="data.example.org",path="/v1/result",line=4):
        return task_intent.analyze(self.script if code is None else code,host,
                                   (line,task_intent.fingerprint(host,path)))[0]

    def test_new_sites_same_code_distinct_origins(self):
        self.assertEqual(self.analyze(),"service_input_extract_structured")
        self.assertEqual(self.analyze(host="files.example.org",path="/index.json"),"service_input_extract_structured")
        for changes in (dict(host="unrelated.example.org"),dict(path="/index.json"),dict(line=3)):
            with self.assertRaises(Problem):
                self.analyze(**changes)

    def test_same_host_distinct_tasks_and_no_raw_text_in_facts(self):
        check=self.script.replace('print(value["count"])','assert value["count"] > 0')
        self.assertEqual(self.analyze(check),"service_input_check_structured")
        measure=self.script.replace('print(value["count"])','print(len(value))')
        self.assertEqual(self.analyze(measure),"service_input_measure_structured")
        facts=task_intent.signals()[self.analyze()]
        for private in ("data.example.org","/v1/result","value[","count"):
            self.assertNotIn(private,facts)

    def test_unrelated_inputs_do_not_borrow_result(self):
        code="""import urllib.request as req
a=req.urlopen("https://data.example.org/v1/result")
b=req.urlopen("https://files.example.org/index.json")
print(len(b.read()))
"""
        with self.assertRaises(Problem):
            self.analyze(code,line=2)
        self.assertEqual(self.analyze(code,"files.example.org","/index.json",3),"service_input_measure_structured")
        with self.assertRaises(Problem):
            task_intent.analyze(code,"files.example.org",None)

    def test_sensitive_and_ambiguous_operations_have_no_authority(self):
        for bad in ("/tracking","/login","/events/metric","/?key=abc","//another.org","/../x"):
            with self.subTest(path=bad),self.assertRaises(Problem):
                self.analyze(self.script.replace("/v1/result",bad),path=bad)
        for line in ('print("done")','value=0\n        print(value)','if False: print(value)',
                     'exit()\n        print(value)','exec(value)','print(response.status)'):
            with self.subTest(case=line),self.assertRaises((Problem,ValueError)):
                self.analyze(self.script.replace('print(value["count"])',line))

    def test_random_first_seen_origins_need_no_enrollment(self):
        import secrets
        for _ in range(10):
            host=secrets.token_hex(6)+".example.org"
            self.assertEqual(self.analyze(self.script.replace("data.example.org",host),host=host),
                             "service_input_extract_structured")

    def test_inference_budget_and_task_question_for_every_result(self):
        import decision
        for signal in task_intent.signals():
            self.assertLess(len(task_intent.compact(signal)+" Repeated attempts."),300)
            self.assertEqual(decision.question_for(signal),task_intent.QUESTION)
            self.assertIn("shared scope",decision.question_for(signal))
            self.assertEqual(decision.choices(signal),("expected","review"))
        self.assertEqual(decision.question_for("service_registry"),decision.SERVICE_QUESTION)

    def test_split_result_is_distinct_from_response_size(self):
        code=self.script.replace('print(value["count"])','print(len(response.read().split(b",")))')
        self.assertEqual(self.analyze(code),"service_input_partition_structured")

    def test_destination_is_local_only_and_does_not_override_review(self):
        import decision
        cfg=dict(decision=dict(model="auto"),apple=True)
        signal=self.analyze()
        host="data.example.org"
        trace=dict(issues="inference/model_timeout",elapsed_ms=3)
        with patch.object(Path,"is_file",return_value=True),patch("triage.settings",return_value=cfg), \
             patch("triage.run",return_value="review") as run:
            self.assertEqual(decision.fallback_service(cfg,signal,True,"runtime","unavailable","failed",
                             trace,task_host=host),("apple-service","review"))
            self.assertIn(host,run.call_args.args[1])
            self.assertLess(len(run.call_args.args[1]),300)
            self.assertNotIn(host,str(run.call_args.args[0]))
            self.assertNotIn(host,str(trace)+decision.SIGNALS[signal]+decision.question_for(signal))
            self.assertEqual(decision.fallback_service(cfg,signal,True,"runtime","decider-4b","review",
                             trace,task_host=host),("decider-4b","review"))
            run.assert_called_once()


class InstructionFlow(unittest.TestCase):
    def setUp(self):
        self.case=Discovery("test_unregistered_first_encounter")
        self.addCleanup(self.case.doCleanups)
        self.case.setUp()
        self.case.hint()
        self.ticket=self.case.shell(320)
        self.enterContext(patch("instructions.enabled",return_value=True))
        self.context=self.enterContext(patch("instructions.context",return_value=(["PRIVATE"],"active")))
        self.classify=self.enterContext(patch("instructions.classify",return_value="test"))

    def test_original_task_category_and_revalidation(self):
        ident=self.case.fixture.incident()
        t=self.case.t
        self.assertEqual(t.vote.call_args.args[1],"service_input_measure_page_test")
        self.assertNotIn("PRIVATE",str(t.vote.call_args)+str(self.ticket.item))
        self.context.return_value=(["changed"],"new")
        t.poll()
        self.assertFalse(t.actions or self.ticket.retry)
        self.assertNotEqual(t.state(ident),"service_allowed")

    def test_no_instruction_never_falls_back_to_plain_get(self):
        self.context.side_effect=Problem("missing")
        ident=self.case.fixture.incident()
        t=self.case.t
        t.vote.assert_not_called()
        t.poll()
        self.assertFalse(t.actions or self.ticket.retry)
        self.assertNotEqual(t.state(ident),"service_allowed")
