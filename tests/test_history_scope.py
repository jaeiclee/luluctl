import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from test_cli import CLI,block,snapshot
sys.path.insert(0,CLI)
import history_scope as evidence, triage,notice,buttons,check,events
from common import digest
sys.path.pop(0)


class Scope(unittest.TestCase):
    def setUp(self):
        root=Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(patch.object(triage,"STATE",root))
        self.root=root/"tools"
        self.root.mkdir()
        self.path=self.root/"runtime"
        self.path.write_bytes(b"tool")
        self.path.chmod(0o700)
        self.at=time.time()
        item=dict(sha256=evidence.fingerprint(self.path,self.at),name=digest("runtime"),
                  root=digest(str(self.root)),role="runtime",basis="traffic")
        data=dict(version=1,roots=[item["root"]],files={digest(str(self.path)):item})
        evidence.location().write_text(json.dumps(data))
        evidence.location().chmod(0o600)

    def test_same_name_and_same_path_are_not_trust(self):
        self.assertIsNone(evidence.inspect(str(self.root.parent/"tools2/runtime")))
        self.assertEqual(evidence.inspect(str(self.root/"2/runtime"))["state"],"moved")
        self.assertEqual(evidence.inspect(str(self.root/"other"))["state"],"new")
        self.path.write_bytes(b"changed")
        self.assertEqual(evidence.inspect(str(self.path))["state"],"changed")
        self.path.unlink()
        self.path.symlink_to("/bin/ls")
        self.assertEqual(evidence.inspect(str(self.path))["state"],"unverified")
        evidence.location().chmod(0o644)
        self.assertEqual(evidence.inspect(str(self.path))["state"],"invalid")

    def test_exact_event_lookup_check_and_card_do_not_expose_paths(self):
        data=snapshot(block(path=str(self.path),at=self.at))
        ev=events.parse(data,time.time())[0]
        row,info=buttons.sample()
        row.update(app=ev.app,id=digest("incident:"+ev.key),first=ev.at,last=ev.at,total=1)
        with patch("eligibility.decode",return_value=[]),patch("events.snapshot",return_value=data), \
                patch("review.ARCHIVE") as archive:
            archive.read_bytes.return_value=b""
            self.assertEqual(evidence.incident(row)["state"],"known")
        info=notice.describe(row,snapshot=data)
        card=buttons.card(row,info,"key")
        self.assertIn("점검 당시 통신",card["text"])
        self.assertNotIn(str(self.root),str(card))
        result=check.report("runtime",1,data,[])
        self.assertEqual(result["folder_evidence"][0]["state"],"known")
