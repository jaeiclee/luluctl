import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from test_cli import CLI

sys.path.insert(0, CLI)
import installation, agent_shell, recovery, monitor, agent_work
from common import Problem
sys.path.pop(0)


class InstalledBundle(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.keg = self.root/"Cellar/luluctl/1.0"
        self.opt = self.root/"opt/luluctl"
        self.opt.parent.mkdir()
        self.opt.symlink_to(self.keg)
        self.app = Path("libexec/luluctl.app")
        self.cli = self.app/installation.CLI
        (self.keg/self.cli).parent.mkdir(parents=True)
        (self.keg/self.cli).touch()
        self.enterContext(patch.object(installation,"PREFIXES",(self.root,)))
        self.enterContext(patch.dict(os.environ,HOME=str(self.root)))

    def test_active_keg_uses_stable_opt_for_agent(self):
        for location in (self.keg,self.opt):
            with patch.object(sys,"argv",[str(location/self.cli)]):
                recovery.installed()
                self.assertEqual(installation.bundle(), self.opt/self.app)
                self.assertIn(str(self.opt/self.app/"Contents/Resources/agent-python.zip"),agent_shell.snippet())

    def test_foreign_link_stale_keg_and_redirected_zip_are_rejected(self):
        foreign = self.root/"other"
        (foreign/self.cli).parent.mkdir(parents=True)
        (foreign/self.cli).touch()
        (self.keg/self.cli).unlink()
        (self.keg/self.cli).symlink_to(foreign/self.cli)
        with patch.object(sys,"argv",[str(self.keg/self.cli)]):
            self.assertFalse(installation.installed())
        (self.keg/self.cli).unlink()
        (self.keg/self.cli).touch()
        self.opt.unlink()
        self.opt.symlink_to(foreign)
        for location in (self.keg, self.opt, foreign):
            with patch.object(sys,"argv",[str(location/self.cli)]):
                with self.assertRaises(Problem):
                    recovery.installed()

    def test_guard_reset_only_after_stop(self):
        import runpy, io
        folder = self.root/"Library/Application Support/luluctl"
        folder.mkdir(parents=True,mode=0o700)
        for count, expected in [(2,2),(5,0)]:
            monitor.atomic(folder/"monitor.starts",str(count))
            with patch.object(sys,"argv",[CLI,"monitor","--reset-guard"]), patch("recovery.installed"), \
                    patch("sys.stdout",io.StringIO()), patch("sys.stderr",io.StringIO()), self.assertRaises(SystemExit) as result:
                runpy.run_path(CLI,run_name="__main__")
            self.assertEqual(result.exception.code,expected)
            self.assertEqual(monitor.starts(folder),expected)
        self.assertEqual(monitor.history(folder)[-1][1],"restart_limit")
