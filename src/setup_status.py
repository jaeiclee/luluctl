"""Offline checklist. Never probe the network or print credential values."""
import importlib.util
import os
from pathlib import Path
import sys

from common import emit
import permissions
import triage


def show():
    cfg=triage.settings()
    installed=Path(sys.argv[0]).absolute()==Path.home()/"Applications/luluctl.app/Contents/Resources/cli.pyz"
    try:
        ready=installed and permissions.PROGRAM.read_bytes()==permissions.source()
    except OSError:
        ready=False
    sdk=importlib.util.find_spec("slack_sdk") is not None
    missing=[]
    if cfg["dm"]:
        if not sdk:
            missing.append("slack_sdk")
        keys=["BOT_TOKEN","OWNER"]
        if cfg["owner_details"] and cfg["slack_mode"]=="socket":
            keys.append("APP_TOKEN")
        missing.extend("LULUCTL_SLACK_"+k for k in keys if not os.getenv("LULUCTL_SLACK_"+k))
    emit(kind="setup",installed=installed,writer_matches=ready,
         route=("local" if not cfg["dm"] else cfg["slack_mode"] if cfg["owner_details"] else "slack-summary"),
         missing=missing,apple=cfg["apple"],decision_configured=bool(cfg.get("decision")),
         monitor_state_exists=(triage.STATE/"luluctl-v1.sqlite").is_file(),
         next_checks=["luluctl doctor","luluctl events status"]+
                     (["luluctl permissions status","luluctl repair status"] if ready else []))
    return int(bool(missing))
