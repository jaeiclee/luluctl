import hashlib
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
import unicodedata
from unittest.mock import patch

from test_cli import CLI, block, snapshot
sys.path.insert(0,CLI)
import attribution, buttons, events, notice, eligibility, review
from common import digest
sys.path.pop(0)


class Attribution(unittest.TestCase):
    def setUp(self):
        self.folder=Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.catalog=self.folder/"origins.json"
        self.enterContext(patch.object(attribution,"CATALOG",self.catalog))
        self.path=self.folder/"private-project"/"tunnel-client"
        self.path.parent.mkdir()
        self.path.write_bytes(b"example")
        self.entry=dict(app="Example Helper",role="mcp_tunnel",adhoc=True,
                        sha256=hashlib.sha256(self.path.read_bytes()).hexdigest())
        self.configure()

    def configure(self):
        self.catalog.write_text(json.dumps({digest(str(self.path)):self.entry}))
        self.catalog.chmod(0o600)

    def burst(self):
        path=str(self.path)
        def event(tick,peer,rule):
            row=block(tick,path)
            row["eventMessage"]=f"blocked {path} -> {peer} (rule: {rule})"
            return row
        detail=(f"RULE: pid: all, path: {path}, name: tunnel-client, endpoint addr: api.openai.com, "
                "endpoint port: 443, action: 0, type: 4, disabled: 0, creation: today, expiration: never")
        rows=[event(1,"1.1.1.1:443","(null)")]
        rows.extend(event(n,"1.1.1.1:443" if n%2 else "2001:db8::1.443",detail)
                    for n in range(2,45))
        raw=snapshot(*rows).encode()
        records=events.parse(raw,time.time())
        row=dict(id=digest("incident:"+records[0].key),app=records[0].app,first=records[0].at,
                 last=records[-1].at,total=44,category="other",target="other",done=1,hermes="verify",
                 allows=0,blocks=2)
        return row,notice.describe(row,snapshot=raw)

    def test_mixed_peers_preserve_first_and_explain_the_app(self):
        row,info=self.burst()
        self.assertEqual([n for _,n in info["targets"]],[1,43])
        self.assertIn("공인 IP",info["targets"][0][0])
        self.assertIn("api.openai.com:443",info["targets"][1][0])
        card=buttons.card(row,info,"a"*32)
        for text in (card["text"],card["blocks"][1]["text"]["text"]):
            for expected in ("Example Helper","tunnel-client","도구","43회","첫 연결","임시 서명"):
                self.assertIn(expected,text)
            for hidden in ("private-project",str(self.folder),"1.1.1.1","2001:db8","원인 확인","주소·포트 미확인"):
                self.assertNotIn(hidden,text)
        self.assertNotIn("luluctl_allow",str(card))
        facts=buttons.analysis_facts(row,info)
        self.assertIn("service=tunnel",facts)
        for hidden in ("Example","api.openai.com","443","tunnel-client","private-project"):
            self.assertNotIn(hidden,facts)

    def test_profile_needs_exact_path_and_bytes(self):
        self.path.write_bytes(b"changed")
        row,info=self.burst()
        self.assertIsNone(info["role"])
        self.assertFalse(info["adhoc"])
        self.assertEqual(info["app"],"tunnel-client")
        text=buttons.card(row,info,"a"*32)["text"]
        self.assertIn("예상 용도",text)
        self.assertNotIn("Example Helper",text)
        self.assertIn("service=ai_service",buttons.analysis_facts(row,info))

    def test_untrusted_catalog_and_unsafe_names(self):
        self.catalog.chmod(0o644)
        self.assertIsNone(attribution.profile(str(self.path)))
        for name in ("<@here>","private/token","secret","a"*60,"api_key","password","   "):
            self.entry["app"]=name
            self.configure()
            self.assertIsNone(attribution.profile(str(self.path)))
        self.assertEqual(attribution.identify("/Users/private/secret-tool",None)["app"],"앱 이름 미확인")
        self.assertEqual(attribution.identify("/Users/private/Client.app/Contents/MacOS/node",None)["app"],"Client")

    def test_ipv6_presentation_cannot_change_authorization(self):
        rule=events.RULE.fullmatch("RULE: pid: all, path: /bin/sample, name: sample, endpoint addr: api.openai.com, "
             "endpoint port: 443, action: 0, type: 4, disabled: 0, creation: today, expiration: never")
        self.assertIn("api.openai.com",notice.destination("2001:db8::1.443",rule,False))
        for bad in ("2001:db8::1.80","2001:db8::1.65536","2001:db8::1:443","secret.invalid.443"):
            self.assertNotIn("api.openai.com",notice.destination(bad,rule,False))
        self.assertFalse(events.consistent("2001:db8::1.443","api.openai.com","443"))

    def test_one_opaque_peer_is_not_a_claim_about_a_domain(self):
        info=dict(app="Helper",executable="node",role=None,services=[])
        self.assertIn("공유",attribution.explanation(info)[0])
        self.assertNotIn("OpenAI",str(attribution.explanation(info)))
        info["services"]=["api.openai.com","github.com"]
        self.assertIn("여러 서비스",attribution.explanation(info)[0])

    def test_localized_title_keeps_words_and_normalizes_korean(self):
        title="바람의 섬: 2030"
        path="/Applications/"+unicodedata.normalize("NFD",title)+".app/Contents/MacOS/Helper"
        self.assertEqual(notice.app_title(path,False),title)
        self.assertEqual(attribution.identify(path,None)["app"],title)
        for value in ("https://example.org","host:443","<@here>","도구: secret","도구:\n도구"):
            self.assertFalse(attribution.safe_name(value))

    def test_wrapper_matches_only_unique_exact_rule(self):
        path="/var/folders/private/session/Wrapper/2030.app"
        rule=dict(path="/private"+path+"/2030",key="org.sample.island",endpointAddr="service.example.org",
                  endpointPort="443",type=3,action=0)
        refs={(rule["path"],rule["endpointAddr"],"443",3)}
        with patch.object(review,"ARCHIVE",self.catalog),patch.object(eligibility,"decode") as decode, \
             patch.object(attribution,"installed_name",return_value="바람의 섬: 2030") as resolve:
            for rules in ([],[rule,rule],[dict(rule,isDisabled=1)],[dict(rule,endpointPort="80")],
                          [dict(rule,key="secret/path")],[dict(rule,action=1)]):
                decode.return_value=rules
                self.assertIsNone(attribution.wrapper_name(path,refs))
            decode.return_value=[rule]
            self.assertIsNone(attribution.wrapper_name(path.replace("session","different"),refs))
            resolve.assert_not_called()
            self.assertEqual(attribution.wrapper_name(path,refs),("바람의 섬: 2030","2030"))
            resolve.assert_called_once_with("org.sample.island","2030")

    def test_wrapper_title_used_in_first_and_dismissed_card(self):
        import sqlite3
        from unittest.mock import Mock
        path="/var/folders/private/session/Wrapper/2030.app"
        rule=dict(path="/private"+path+"/2030",key="org.sample.island",endpointAddr="service.example.org",
                  endpointPort="443",type=3,action=0)
        item=block(path=path)
        item["eventMessage"]=(f"blocked {path} -> service.example.org:443 (rule: RULE: pid: all, "
            f"path: {rule['path']}, name: 2030, endpoint addr: service.example.org, endpoint port: 443, "
            "action: 0, type: 3, disabled: 0, creation: yesterday, expiration: never)")
        raw=snapshot(item).encode()
        e=events.parse(raw,time.time())[0]
        row=dict(id=digest("incident:"+e.key),app=e.app,first=e.at,last=e.at,total=1,
                 done=1,category=e.category,state="question",answer_deadline=time.time()+600)
        db=sqlite3.connect(":memory:",isolation_level=None)
        self.addCleanup(db.close)
        db.row_factory=sqlite3.Row
        db.execute(buttons.SCHEMA)
        cfg=dict(dm="D123456789",owner_details=True)
        key="a"*32
        db.execute("INSERT INTO buttons VALUES(?,?,?,?,?,NULL,0)",(digest(key),row["id"],
                   digest(cfg["dm"]+":owner"),"123.456",time.time()+600))
        api=Mock()
        api.chat_update.return_value={"ok":True}
        with patch.object(review,"ARCHIVE",self.catalog),patch.object(eligibility,"decode",return_value=[rule]), \
             patch.object(attribution,"installed_name",return_value="바람의 섬: 2030"), \
             patch.object(events,"snapshot",return_value=raw),patch.object(buttons.triage,"STATE",self.folder), \
             patch.object(buttons.routing,"lookup",return_value=row),patch.object(buttons.routing,"record_answer"):
            info=notice.describe(row)
            first=buttons.card(row,info,key)
            self.assertFalse(info["verified"])
            buttons.respond(db,cfg,dict(key=key,action="luluctl_dismiss_v3",user="owner",dm=cfg["dm"],
                                        ts="123.456"),api,"owner")
            for card in (first,api.chat_update.call_args.kwargs):
                self.assertIn("바람의 섬: 2030",card["text"])
                self.assertNotIn("2030.app",str(card))
                self.assertNotIn("/var/",str(card))
                self.assertNotIn("org.sample",str(card))
                self.assertNotIn("luluctl_allow",str(card))
