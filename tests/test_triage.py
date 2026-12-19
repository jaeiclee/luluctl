import sys
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from test_cli import CLI, block, snapshot

sys.path.insert(0, CLI)
import events
import spool
import triage
import routing
sys.path.pop(0)


class Review(unittest.TestCase):
    def test_minimal_data_restart_and_single_dm(self):
        import importlib
        sys.path.insert(0, CLI)
        desktop = importlib.import_module("desktop")
        sys.path.pop(0)
        cfg = triage.policy(True, "D123456789")
        with tempfile.TemporaryDirectory() as folder, patch.object(triage, "settings", return_value=cfg):
            with spool.connect(folder, "desktop", "unified-log") as db:
                db.execute(triage.SCHEMA)
                routing.install(db)
                now = time.time()
                row = block()
                row["eventMessage"] = row["eventMessage"].replace("hidden.invalid", "metrics.invalid")
                events_in = events.parse(snapshot(row), time.time())
                for _ in range(2):
                    spool.ingest(db, events_in, now, time.time(), triage.enqueue)
            with spool.connect(folder, "desktop") as db, patch.object(triage, "inspect_rules", return_value=(1, 2)), \
                    patch.object(triage, "evaluate", side_effect=["failed", "verify"]) as model, \
                    patch.object(triage, "send", return_value="sent") as dm, \
                    patch.object(desktop, "submit", return_value="native") as banner:
                triage.process(db, cfg, triage.take(db, cfg))
                dm.assert_not_called()
                db.execute("UPDATE reviews SET due=0")
                triage.process(db, cfg, triage.take(db, cfg))
                self.assertIsNone(triage.take(db, cfg))
                self.assertTrue(triage.dispatch(db,cfg))
                self.assertFalse(triage.dispatch(db,cfg))
                banner.assert_not_called()
                dm.assert_called_once()
                self.assertEqual([c.args[0] for c in model.call_args_list], ["apple","apple"])
                for c in model.call_args_list:
                    self.assertEqual(c.args[1], "class=application target=unverified allows=1 blocks=2")
                message = dm.call_args.args[1]
                for private in ("Widget", "metrics.invalid", "/Users", "PRIVATE", "443"):
                    self.assertNotIn(private, message.replace(message.split("#")[1][:8], ""))
                self.assertEqual(db.execute("SELECT done FROM reviews").fetchone()[0], 1)

    def test_closed_outputs_and_strict_receipts(self):
        with patch.object(triage, "run", return_value="grant permission"):
            self.assertEqual(triage.evaluate("apple", "test"), "failed")
        from unittest.mock import Mock
        api=Mock()
        with patch("buttons.client",return_value=(api,"owner")):
            for response in ({},{"ok":True},{"ok":True,"ts":"1","channel":"D000000000"}):
                api.chat_postMessage.return_value=response
                self.assertEqual(triage.send("D123456789","test"),"unconfirmed")
            api.chat_postMessage.return_value=dict(ok=True,ts="1",channel="D123456789")
            self.assertEqual(triage.send("D123456789","test"),"sent")
        with self.assertRaises(triage.Problem):
            triage.policy(True,"C123456789")
        with self.assertRaises(triage.Problem):
            triage.policy(True,None,True)

    def test_opt_in_and_no_stale_delivery(self):
        with tempfile.TemporaryDirectory() as folder, spool.connect(folder, "desktop", "unified-log") as db:
            db.execute(triage.SCHEMA)
            routing.install(db)
            now = time.time()
            for i, enabled in enumerate((False, True)):
                cfg = triage.policy(enabled)
                with patch.object(triage, "settings", return_value=cfg):
                    items = events.parse(snapshot(block(i, path=f"/test/{i}")), time.time())
                    spool.ingest(db, items, now, time.time(), triage.enqueue)
            self.assertEqual(db.execute("SELECT count(*) FROM reviews").fetchone()[0], 2)
            db.execute("UPDATE incidents SET first=first-121")
            self.assertIsNone(triage.take(db, cfg))
            self.assertEqual(db.execute("SELECT done FROM reviews").fetchone()[0], -1)
