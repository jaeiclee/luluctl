"""Local Notification Center consumer. Never interpolate input into AppleScript."""
import subprocess
import sys
from pathlib import Path

from common import Problem, emit
import spool

SCRIPT = """
on run argv
    display notification (item 2 of argv) with title (item 1 of argv) sound name "Glass"
    return "submitted"
end run
"""
STOPPED = "0" * 32


def submit(ident, name):
    binary = Path(sys.argv[0]).parent.parent / "MacOS" / "luluctl"
    try:
        if Path(sys.argv[0]).name == "cli.pyz" and binary.is_file():
            result = subprocess.run([str(binary), "_post"], input=f"{ident}\n{name}\n",
                                    text=True, capture_output=True, timeout=4)
            if result.returncode == 0 and result.stdout.strip() == "submitted":
                return "native"
            # Only retry via AppleScript when the native request wasn't submitted.
            if result.stdout.strip() != "fallback":
                return None
        title = "luluctl · Monitor stopped" if ident == STOPPED else "LuLu · Connection blocked"
        result = subprocess.run(["/usr/bin/osascript", "-e", SCRIPT, title, name],
                                stdin=subprocess.DEVNULL, text=True, capture_output=True, timeout=4)
        if result.returncode == 0 and result.stdout.strip() == "submitted":
            return "script"
    except (subprocess.TimeoutExpired, OSError, UnicodeError):
        pass
    return None


def drain(db, records, names):
    lookup = {r.app: r.name for r in records} if names else {}
    for _ in range(8):
        item = spool.claim(db, report_failure=False)
        if not item:
            return
        name = lookup.get(item["app"], "App " + item["app"][:8])
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='routing'").fetchone():
            if db.execute("SELECT 1 FROM routing WHERE id=? AND state='question'", (item["id"],)).fetchone():
                name = f"#{item['id'][:8]} {name[:18]} · DM 미확인. 장애 시 Hermes에 luluctl {item['id'][:8]} 점검"
        channel = submit(item["id"], name)
        try:
            status = spool.settle(db, item["id"], item["attempt"], bool(channel),
                                  accepted=channel or "acked")
        except Problem as exc:
            if str(exc) != "invalid_or_expired_lease":
                raise
            emit(error=True, issue="notification_lease_expired")
            continue
        if not channel:
            emit(error=True, issue="notification_failed", status=status)
