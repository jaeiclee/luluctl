import json
import sys
import time
import unittest
from test_cli import CLI
sys.path.insert(0,CLI)
import buttons, notice, permits
sys.path.pop(0)


def rule(host="*",port="*",**changes):
    base=dict(key="org.example.App",path="/Apps/Example.app",type=3,action=1,uuid="one",
              isEndpointAddrRegex=0,endpointAddr=host,endpointPort=port)
    return dict(base,**changes)


class Permits(unittest.TestCase):
    def test_scope_and_overrides_are_diagnostic_only(self):
        rows=[rule(),rule("private.example.org","53",type=4,action=0),
              rule("private.example.org","53"),rule("1.1.1.1","443"),rule("10.0.0.1","123"),
              rule(path="/Apps/*",key="/Apps/*"),rule(isDisabled=1),rule(expiration=123)]
        before=json.dumps(rows)
        stats=permits.summarize(rows)
        self.assertEqual(stats["scopes"],dict(app=1,domain=1,public_ip=1,local_ip=1,folder=1))
        self.assertEqual(stats["services"],dict(dns=1,web=1,custom=1))
        self.assertEqual(stats["findings"],dict(overlap=1,override=1,address=1,folder=1))
        self.assertNotIn("private.example.org",json.dumps(stats))
        self.assertNotIn("/Apps",json.dumps(stats))
        self.assertEqual(before,json.dumps(rows))

    def test_alias_keeps_manual_exceptions_separate_from_exact_path(self):
        rows=[rule(),rule("example.org","443",action=0,path="org.example.App"),
              rule(path="/Apps/Other.app"),rule(path="org.other",key="org.other")]
        paths=permits.with_aliases(rows,{rows[0]["path"]})
        self.assertEqual(paths,{rows[0]["path"],"org.example.App"})
        self.assertEqual(permits.summarize(rows)["findings"],{"exceptions":1})

    def test_permanent_offer_is_clear_about_scope(self):
        for target,hint in [("example.org:53","53번 허용"),("example.org:443","443번 포트"),
                            ("1.1.1.1:443","공유되거나"),("example.org:222","직접 사용")]:
            row,info=buttons.sample()
            info.update(signals={"functional"})
            card=buttons.card(row,info,"token",offer=("proof",time.time()+45,target,"Example","org.example"))
            control=card["blocks"][2]["elements"][0]
            self.assertEqual(control["action_id"],"luluctl_allow_v4")
            self.assertIn(hint,str(card))
            self.assertIn(target,card["text"])
            self.assertIn("계속 적용",card["text"])
            if target.startswith("1."):
                self.assertNotIn("연결만 허용하세요",card["text"])
        self.assertIn("주소 조회",notice.destination("api.openai.com:53",None,False))
