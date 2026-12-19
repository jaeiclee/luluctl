"""Coordinate verified user-side plans and the fixed root-owned writer."""
import uuid
import permissions
import rule_writer
import json
import os
from pathlib import Path
import plistlib
import re
import signal
import stat
import subprocess
import time

from common import Problem
from eligibility import require, check_delta, check_append, decode, prior, select
from review import ARCHIVE

APP = Path("/Applications/LuLu.app")
EXT = "com.objective-see.lulu.extension"
ENV = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"}


def run(*cmd, timeout=8):
    try:
        outcome = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True,
                                 timeout=timeout, env=ENV, cwd="/", umask=0o022)
    except (subprocess.TimeoutExpired, OSError):
        raise Problem("system_command_unavailable") from None
    require(outcome.returncode == 0, "system_command_failed")
    return outcome.stdout.decode(errors="replace"), outcome.stderr.decode(errors="replace")


def identity(path):
    require(os.path.isabs(path) and os.path.realpath(path) == path and
            (os.path.isfile(path) or (path.endswith(".app") and os.path.isdir(path)))
            and not any(c in path for c in "\r\n\0"), "unsafe_path")
    _, text = run("/usr/bin/codesign", "-dvv", path)
    def get(name):
        match = re.search("^" + name + "=(.+)$", text, re.M)
        return match[1] if match else ""
    ident, auth, team = get("Identifier"), get("Authority"), get("TeamIdentifier")
    require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]+", ident), "bad_identifier")
    if auth.startswith("Developer ID Application: "):
        require(re.fullmatch("[A-Z0-9]{10}", team) and auth.endswith(f"({team})"),
                "team_mismatch")
        requirement = ('anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13] exists'
                       f' and certificate leaf[subject.OU] = "{team}"')
        key = ident + ":" + auth
    elif auth == "Apple Mac OS Application Signing":
        requirement = "anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9] exists"
        key = ident
    else:
        requirement, key = "anchor apple", ident
    run("/usr/bin/codesign", "--verify", "--strict", "-R=" + requirement +
        f' and identifier "{ident}"', path)
    return key


def privileges():
    permissions.invoke({"check":1},b"ready")


def grant_preflight(plan):
    require(plan.grant, "owner_grant_required")
    privileges()


def prepare(raw, ext, op, items):
    job=dict(op=op,items=items,before=rule_writer.sha(raw),stamp=time.time(),
             seed=str(uuid.uuid4()),pid=ext[0])
    try:
        return job,rule_writer.render(raw,job)
    except Exception:
        raise Problem("writer_refused") from None


def commit(job, after):
    permissions.invoke({"job":job,"after":rule_writer.sha(after)},b"committed")


def guard():
    info = plistlib.loads((APP / "Contents/Info.plist").read_bytes())
    prefs = plistlib.loads((ARCHIVE.parent / "preferences.plist").read_bytes())
    require(info["CFBundleShortVersionString"] == "4.6.0" and not prefs.get("currentProfile")
            and prefs.get("passiveMode") == 1 and prefs.get("passiveModeAction") == 1
            and prefs.get("passiveModeRules") == 1 and not prefs.get("blockMode")
            and not prefs.get("useBlockList") and not (ARCHIVE.parent / "Profiles").exists(),
            "unsupported_configuration")
    st = ARCHIVE.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_nlink == 1
            and not st.st_mode & 0o022 and not os.path.lexists(str(ARCHIVE)+".tmp-lulu_rules"),
            "unsafe_archive")
    require(not os.path.exists(str(ARCHIVE) + time.strftime(".bak-%Y%m%d-%H%M%S")), "busy")


def process(extension):
    name = EXT if extension else "LuLu"
    found = run("/usr/bin/pgrep", "-x", name)[0].split()
    require(len(found) == 1, "ambiguous_process")
    pid = int(found[0])
    path = run("/bin/ps", "-o", "comm=", "-p", str(pid))[0].strip()
    if extension:
        require(re.fullmatch(r"/Library/SystemExtensions/[A-Fa-f0-9-]{36}/com\.objective-see\.lulu"
                             r"\.extension\.systemextension/Contents/MacOS/com\.objective-see\.lulu\.extension",
                             path), "extension_path")
        # Reject duplicate extension matches before planning a restart.
        require(run("/usr/bin/pgrep", "-f", "objective-see.lulu.extension")[0].split() == found,
                "ambiguous_reload_target")
        bundle = EXT
    else:
        require(path == str(APP / "Contents/MacOS/LuLu"), "app_path")
        bundle = "com.objective-see.lulu.app"
    run("/usr/bin/codesign", "--verify", "--strict",
        f'-R=anchor apple generic and identifier "{bundle}" and certificate leaf[subject.OU] = "VBG97UB4TA"', path)
    return pid, path


def health():
    guard()
    info = run("/usr/bin/systemextensionsctl", "list")[0]
    require(any(EXT + " (4.6.0/" in line and "VBG97UB4TA" in line
                and "[activated enabled]" in line for line in info.splitlines()), "extension_inactive")
    return process(False)[0], process(True)


def recheck(plan, armed):
    if plan.grant:
        grant_preflight(plan)
    else:
        privileges()
    gui, ext = health()
    ev = plan.evidence
    require(ext == (ev.pid, ev.sender), "different_sender")
    raw = ARCHIVE.read_bytes()
    require(select(raw, ev, identity(ev.path), armed, time.time(), grant=plan.grant) == plan, "changed")
    return gui, ext, raw


def disabled(uid):
    matches = [r for r in decode(ARCHIVE.read_bytes()) if r.get("uuid") == uid]
    return (len(matches) == 1 and matches[0]["isDisabled"] == 1
            and matches[0]["type"] == 4 and matches[0]["action"] == 0)


def confirmed(plan, uid=None):
    if not plan.grant:
        return disabled(plan.uid)
    ev = plan.evidence
    rules = [r for r in decode(ARCHIVE.read_bytes()) if r["key"]==plan.key
             and r.get("endpointAddr")==ev.host and r.get("endpointPort")==ev.port
             and not r.get("isDisabled")]
    return (len(rules)==2 and rules[0]["uuid"]==plan.uid and rules[0]["action"]==0
            and rules[0]["type"]==4 and prior(rules[1]) and rules[1].get("scope")==1
            and rules[1]["path"]==ev.path and (uid is None or rules[1]["uuid"]==uid))


def apply(plan, armed, active):
    """A single attempt. The caller durably reserves it before entry."""
    gui, ext, raw = recheck(plan, armed)
    job, after = prepare(raw,ext,"grant" if plan.grant else "restore",[plan.uid])
    uid = check_append(raw,after,plan) if plan.grant else None
    if not plan.grant:
        check_delta(raw,after,plan.uid)
    require(active() and process(False)[0] == gui, "cancelled")
    os.kill(gui, signal.SIGTERM)
    try:
        for _ in range(40):
            try:
                os.kill(gui, 0)
            except ProcessLookupError:
                break
            time.sleep(0.1)
        else:
            raise Problem("app_did_not_quit")
        guard()
        require(process(True) == ext and active() and identity(plan.evidence.path) == plan.key
                and ARCHIVE.read_bytes() == raw, "changed_before_write")
        commit(job,after)
        require(ARCHIVE.read_bytes()==after and confirmed(plan,uid),"write_unconfirmed")
    finally:
        run("/usr/bin/open", "-g", str(APP))
    # The backup filename guard and UI launch can briefly report busy.
    # Retry only the readback, never the write or restart.
    for attempt in range(13):
        try:
            _, new = health()
            require(new[0]!=ext[0], "restart_pending")
            break
        except Problem:
            if attempt==12:
                raise
            time.sleep(0.25)
    require(confirmed(plan, uid), "readback_failed")
    return new


def verdict(plan, new, lines):
    ev = plan.evidence
    endpoint = f"{ev.host}:{ev.port}"
    for line in lines.splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if (not isinstance(row, dict) or (row.get("processID"), row.get("processImagePath")) != new
                or row.get("subsystem") != "com.objective-see.lulu"):
            continue
        msg = row.get("eventMessage", "")
        if msg.startswith(f"blocked {ev.path} -> {endpoint} (rule: "):
            return "blocked_again"
        if (msg.startswith("[LULU] PROCESS: ") and f", FLOW (endpoint): {endpoint}, RULE: RULE:" in msg
                and f", path: {ev.path}, name: " in msg and ", action: 1, type: 3, disabled: 0," in msg
                and msg.endswith(", verdict: 0")):
            return "allowed_observed"
    return "readback_only"


def observe(plan, new):
    # Watch only LuLu's natural decisions. No fabricated connections or DNS.
    command = ["/usr/bin/log", "stream", "--style", "ndjson", "--level", "debug",
               "--predicate", 'subsystem == "com.objective-see.lulu" AND '
               '(eventMessage BEGINSWITH "blocked " OR eventMessage BEGINSWITH "[LULU] PROCESS:")']
    with subprocess.Popen(command, env=ENV, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as p:
        try:
            p.communicate(timeout=20)
            return "readback_only"
        except subprocess.TimeoutExpired:
            p.terminate()
            lines, _ = p.communicate(timeout=5)
    return verdict(plan, new, lines)
