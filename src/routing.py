"""Owner questions are separate from firewall authority and from raw event delivery."""
from collections import Counter
from dataclasses import replace
import re
import time

from common import Problem, emit
import spool
import service_policy

WAIT = 30
TTL = 86400
SCHEMA = """CREATE TABLE IF NOT EXISTS routing (
 id TEXT PRIMARY KEY, scope TEXT, lane TEXT, state TEXT, changed REAL, answer_deadline REAL)"""


def install(db):
    import decision
    service_policy.install(db)
    db.execute(decision.SCHEMA)
    db.execute("CREATE TABLE IF NOT EXISTS agent_flows(id TEXT PRIMARY KEY, request TEXT UNIQUE, job TEXT)")
    db.execute("CREATE TABLE IF NOT EXISTS runtime_web(id TEXT PRIMARY KEY, site TEXT)")
    db.execute("""CREATE TABLE IF NOT EXISTS model_calls(
        id TEXT PRIMARY KEY, input_signal TEXT, attempts INTEGER, elapsed_ms INTEGER, issues TEXT)""")
    db.execute(SCHEMA)
    db.execute("""CREATE TABLE IF NOT EXISTS owner_requests(
        incident TEXT PRIMARY KEY, proof TEXT, deadline REAL, state TEXT)""")
    db.execute("""CREATE TABLE IF NOT EXISTS remembered(
        scope TEXT PRIMARY KEY, incident TEXT UNIQUE, since REAL)""")
    db.execute("CREATE INDEX IF NOT EXISTS route_scope ON routing(scope,state)")


def signed_bundle(path, identifier):
    # A LuLu rule may name the App Store bundle identifier as its path.
    # This proof is only for alert suppression, never for recovery.
    import os
    import subprocess
    if not (re.fullmatch(r"/Applications/[^/]+[.]app", path) and
            os.path.realpath(path) == path and os.path.isdir(path) and
            re.fullmatch(r"[a-zA-Z0-9_-]+(?:[.][a-zA-Z0-9_-]+)+", identifier)):
        return False
    requirement = ('-R=anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9] exists'
                   f' and identifier "{identifier}"')
    try:
        return subprocess.run(["/usr/bin/codesign", "--verify", "--strict", requirement, path],
                              capture_output=True, stdin=subprocess.DEVNULL, timeout=3).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def confirmed_denies(records):
    import eligibility
    import events
    import review
    rules = eligibility.decode(review.ARCHIVE.read_bytes())
    counts = Counter(events.rule_ref(r["path"], r["endpointAddr"], r["endpointPort"])
                     for r in rules if r.get("type") == 3 and r["action"] == 0
                     and eligibility.permanent(r))
    verified = {ref for ref, count in counts.items() if count == 1}
    aliases = {event.alias_ref for event in records if event.alias_ref in verified}
    if aliases:
        apps = {event.app for event in records if event.alias_ref in aliases}
        from common import digest
        signed = {}
        for rule in rules:
            key = rule.get("key")
            if rule["path"] != key or rule["action"] != 0 or rule.get("type") != 3:
                continue
            ref = events.rule_ref(key, rule["endpointAddr"], rule["endpointPort"])
            if ref not in aliases or not eligibility.permanent(rule):
                continue
            for source in rules:
                path = source["path"]
                if (source.get("key") != key or digest(path) not in apps
                        or not eligibility.prior(source)):
                    continue
                if (path,key) not in signed:
                    signed[path,key] = signed_bundle(path,key)
                if signed[path,key]:
                    verified.add((digest(path),ref))
    return verified


def prepare(records,policy):
    # Without a decision model or in ask mode retain the original grouping.
    records=confirm_manual(records)
    if policy.get("decision") and policy.get("policy",{}).get("unknown","observe")=="observe":
        return records
    return [replace(event,web_site=None) if event.web_site is not None else event for event in records]


def confirm_manual(records):
    if not any(event.rule_ref or event.alias_ref for event in records):
        return records
    try:
        verified = confirmed_denies(records)
    except Exception:
        # Missing or unreadable evidence must not suppress a question.
        from common import emit
        emit(error=True, issue="manual_rule_check_failed")
        verified = set()
    return [replace(event, manual=(event.rule_ref in verified or (event.app,event.alias_ref) in verified)) for event in records]


def lane(db, event):
    if event.legacy_scope and event.legacy_scope != event.scope:
        db.execute("UPDATE OR IGNORE remembered SET scope=? WHERE scope=?",
                   (event.scope,event.legacy_scope))
    if event.manual:
        return "manual"
    if db.execute("SELECT 1 FROM remembered WHERE scope IN (?,?)",
                  (event.scope, event.legacy_scope)).fetchone():
        return "muted"
    return event.target


def group(db, event):
    # A burst of intentional denies must never swallow a functional failure.
    kind = lane(db, event)
    if kind=="other" and (event.web_site is not None or event.request_host):
        import agent_work
        flow=agent_work.flow(event)
        if flow:
            # A new socket cannot be swallowed by a previous IP-only question.
            return db.execute("SELECT id FROM agent_flows WHERE request=?",(flow[0],)).fetchone()
    web=kind=="other" and event.web_site is not None
    if web:
        # Exact retries only. Keep a later independent run visible.
        prior=db.execute("""SELECT i.id FROM incidents i JOIN routing q USING(id)
          JOIN decisions d USING(id) JOIN runtime_web w USING(id)
          WHERE i.app=? AND q.scope=? AND q.state='quiet' AND d.outcome='web_batch'
          AND w.site=? AND i.first BETWEEN ? AND ? LIMIT 1""",
          (event.app,event.scope,event.web_site,event.at-20,event.at)).fetchone()
        if prior:
            return prior
    if event.signal == "diagnostic" and kind not in ("manual","muted"):
        quiet=db.execute("""SELECT i.id FROM incidents i JOIN routing q USING(id) JOIN decisions d USING(id)
          WHERE q.scope=? AND i.app=? AND q.state='quiet' AND d.outcome='record'
          AND i.last>=? LIMIT 1""",(event.scope,event.app,event.at-spool.QUIET)).fetchone()
        if quiet:
            return quiet
    # Do not page again for the same unanswered non-actionable question.
    # Retain the original deadline, and never extend a grant or a dismissal.
    if kind == "unverified":
        pending = db.execute("""SELECT i.id FROM routing q JOIN incidents i USING(id)
          WHERE q.scope=? AND q.lane=? AND i.app=? AND q.state='question' AND i.status='dm'
          AND i.last<? AND q.answer_deadline>? AND NOT EXISTS
          (SELECT 1 FROM owner_requests o WHERE o.incident=i.id)
          ORDER BY i.first DESC LIMIT 1""",
          (event.scope, kind, event.app, event.at-spool.QUIET, event.at)).fetchone()
        if pending:
            return pending
    # A name lookup and the connection that follows require different approvals.
    # Keep bursts together within each class, including when a card is open.
    # Preserve one outstanding question across upgrades. A legacy AI-only
    # quiet group must never absorb a newly observed unverified event.
    current = db.execute("""SELECT i.id FROM incidents i JOIN routing q USING(id)
        LEFT JOIN decisions d USING(id) LEFT JOIN runtime_web w USING(id)
        WHERE i.app=? AND i.last>=? AND i.first<=?
        AND (w.id IS NOT NULL)=? AND (w.id IS NULL OR abs(i.first-?)<=20)
        AND (q.lane=? OR (? IN ('other','unverified') AND q.state IN ('question','sending')
             AND q.lane IN ('other','unverified','telemetry')))
        AND (d.id IS NULL OR q.lane IN ('manual','muted') OR (d.signal='dns')=?)
        AND q.state NOT IN ('keep','expired','service_allowed')
        AND (?=0 OR q.scope=?)
        AND (q.state!='quiet' OR q.lane IN ('manual','muted'))
        ORDER BY (q.lane=?) DESC, i.last DESC LIMIT 1""",
        (event.app, event.at-spool.QUIET, event.at+spool.QUIET,
         web,event.at, kind, kind, event.signal=="dns",
         bool((web and event.web_site) or (kind=="other" and event.signal in ("functional","unknown") and service_policy.since(db))),
         event.scope,kind)).fetchone()
    if current:
        db.execute("""UPDATE decisions SET signal='mixed' WHERE id=? AND signal!=?
                     AND outcome IN ('pending','observe')""",(current["id"],event.signal))
        if db.execute("""UPDATE routing SET state='ask',changed=?
                       WHERE id=? AND state='observing'
                       AND NOT EXISTS (SELECT 1 FROM decisions WHERE id=routing.id AND outcome='web_wait')""",(time.time(),current["id"])).rowcount:
            db.execute("UPDATE decisions SET outcome='notify' WHERE id=?",(current["id"],))
    return current


def register(db, ident, event):
    kind = lane(db, event)
    state = "quiet" if kind in ("manual", "muted") else "reviewing"
    if kind=="other" and (event.web_site is not None or event.request_host):
        import agent_work
        flow=agent_work.flow(event)
        if flow:
            db.execute("INSERT INTO agent_flows VALUES(?,?,?)",(ident,*flow))
    if kind=="other" and event.web_site is not None:
        db.execute("INSERT INTO runtime_web VALUES(?,?)",(ident,event.web_site))
    db.execute("INSERT INTO routing VALUES(?,?,?,?,?,?)",
               (ident, event.scope, kind, state, event.at, event.at + TTL))
    db.execute("UPDATE incidents SET status=? WHERE id=?", (state, ident))
    return kind


def quiet_confirmed(db, row, info):
    # A slow signature check can fail on the first pass. Recheck immediately
    # before delivery and require complete coverage at the same DB revision.
    if not info.get("manual_complete") or info["coverage"] != row["total"]:
        return False
    with spool.transaction(db):
        changed = db.execute("""UPDATE routing SET lane='manual',state='quiet',changed=?
          WHERE id=? AND state='sending' AND EXISTS
          (SELECT 1 FROM incidents WHERE id=? AND total=? AND last=?)""",
          (time.time(),row["id"],row["id"],row["total"],row["last"])).rowcount
        if changed:
            db.execute("UPDATE incidents SET status='quiet' WHERE id=?", (row["id"],))
            db.execute("UPDATE reviews SET dm='quiet' WHERE id=?", (row["id"],))
            db.execute("UPDATE decisions SET outcome='manual' WHERE id=?", (row["id"],))
    return bool(changed)


def transition(db, ident, old, new, status):
    with spool.transaction(db):
        if not db.execute("UPDATE routing SET state=?,changed=? WHERE id=? AND state=?",
                          (new, time.time(), ident, old)).rowcount:
            return False
        db.execute("UPDATE incidents SET status=? WHERE id=?", (status, ident))
        return True


def fallback(db, ident, old):
    return transition(db, ident, old, "question", "pending")


def web_batch(db,app,first):
    # Different IPs and repeated attempts are not independent sites.
    return db.execute("""SELECT count(DISTINCT w.site) FROM incidents i JOIN runtime_web w USING(id)
        WHERE i.app=? AND i.first BETWEEN ? AND ? AND w.site!=''""",
        (app,first-2,first+2)).fetchone()[0]>=3


def settle_web(db,now):
    # A batch may span two log scans. Settle in the same transaction as expiry.
    for ident,app,first in db.execute("""SELECT i.id,i.app,i.first FROM incidents i
            JOIN decisions d USING(id) JOIN routing q USING(id)
            WHERE d.outcome='web_wait' AND q.state='observing'""").fetchall():
        quiet=web_batch(db,app,first)
        if not quiet and now<first+4:
            continue
        db.execute("UPDATE decisions SET outcome=?,changed=? WHERE id=?",
                   ("web_batch" if quiet else "notify",now,ident))
        db.execute("UPDATE routing SET state=?,changed=? WHERE id=?",
                   ("quiet" if quiet else "ask",now,ident))
        if quiet:
            db.execute("UPDATE reviews SET dm='quiet' WHERE id=?",(ident,))
            db.execute("UPDATE incidents SET status='quiet' WHERE id=?",(ident,))


def expire(db):
    now = time.time()
    with spool.transaction(db):
        if db.execute("SELECT 1 FROM sqlite_master WHERE name='task_links'").fetchone():
            db.execute("DELETE FROM task_links WHERE id NOT IN (SELECT id FROM incidents)")
        db.execute("DELETE FROM agent_flows WHERE id NOT IN (SELECT id FROM incidents)")
        db.execute("DELETE FROM runtime_web WHERE id NOT IN (SELECT id FROM incidents)")
        settle_web(db,now)
        db.execute("DELETE FROM decisions WHERE id NOT IN (SELECT id FROM incidents)")
        db.execute("DELETE FROM service_latency WHERE id NOT IN (SELECT id FROM decisions)")
        db.execute("DELETE FROM service_queue WHERE id NOT IN (SELECT id FROM decisions)")
        db.execute("""UPDATE service_queue SET state='timeout',changed=?
                      WHERE state='pending' AND changed<=?""",(now,now-60))
        db.execute("""UPDATE routing SET state='ask',changed=? WHERE state='service_pending'
                    AND id IN (SELECT id FROM service_queue WHERE state='timeout')""",(now,))
        db.execute("""UPDATE decisions SET outcome='notify' WHERE outcome='service_pending'
                   AND id IN (SELECT id FROM routing WHERE state='ask')""")
        db.execute("DELETE FROM model_calls WHERE id NOT IN (SELECT id FROM decisions)")
        db.execute("""UPDATE routing SET state='ask',changed=? WHERE state='observing' AND changed<=?""",
                   (now,now-10))
        db.execute("""UPDATE decisions SET outcome='notify' WHERE outcome='observe' AND id IN
                   (SELECT id FROM routing WHERE state='ask')""")
        db.execute("DELETE FROM owner_requests WHERE deadline<?",(now-TTL,))
        db.execute("""DELETE FROM routing WHERE id NOT IN (SELECT id FROM incidents)
                      AND (state!='keep' OR changed<=?)""", (now-TTL,))
        db.execute("""UPDATE routing SET state='expired' WHERE state='question'
                      AND answer_deadline<=?""", (now,))
        # A stalled model, interrupted send, or stopped coordinator must not
        # indefinitely hide a new incident. Never replay stale questions.
        # Keep the normal 12s coordinator deadline except for the bounded restart gap.
        resume=0
        if db.execute("SELECT 1 FROM sqlite_master WHERE name='restart_guard'").fetchone():
            resume=db.execute("SELECT resume FROM restart_guard WHERE id=1").fetchone()[0]
        candidate_cutoff=now-(55 if now<resume+5 else 12)
        for ident, first in db.execute("""SELECT id,first FROM routing JOIN incidents USING(id)
                WHERE (state='reviewing' AND first<=?) OR (state='ask' AND first<=?) OR (state='sending' AND changed<=?)
                   OR (state='candidate' AND changed<=?)""", (now-WAIT, now-spool.BACKFILL, now-30, candidate_cutoff)).fetchall():
            fresh = first > now-spool.BACKFILL
            if fresh and db.execute("SELECT state FROM routing WHERE id=?", (ident,)).fetchone()[0] != "sending":
                db.execute("UPDATE routing SET state='ask',changed=? WHERE id=?", (now,ident))
                continue
            db.execute("UPDATE routing SET state=?,changed=? WHERE id=?",
                       ("question" if fresh else "expired", now, ident))
            db.execute("UPDATE incidents SET status=? WHERE id=?", ("pending" if fresh else "expired",ident))


def lookup(db, short):
    if not re.fullmatch("[0-9a-f]{8,32}", short):
        raise Problem("need_incident_id")
    rows = db.execute("""SELECT i.id,i.app,i.first,i.last,i.total,i.status,q.lane,q.state,q.answer_deadline,
                       r.done,r.apple,r.category,r.target,r.allows,r.blocks
                       FROM routing q JOIN incidents i USING(id) JOIN reviews r USING(id)
                       WHERE i.id LIKE ?""", (short+"%",)).fetchall()
    if len(rows) != 1:
        raise Problem("unknown_or_ambiguous_incident")
    return dict(rows[0])


def record_answer(db,row,answer):
    if answer not in ("keep","investigate","dismiss") or row["state"] != "question" or row["answer_deadline"] <= time.time():
        raise Problem("no_open_question")
    if answer=="investigate":
        # A request for information is not a disposition.
        return
    if answer=="keep":
        db.execute("""INSERT OR REPLACE INTO remembered(scope,incident,since)
                      SELECT scope,id,? FROM routing WHERE id=?""",(time.time(),row["id"]))
    db.execute("UPDATE routing SET state=?,changed=? WHERE id=?",
               (answer,time.time(),row["id"]))
    db.execute("UPDATE incidents SET status='answered' WHERE id=?", (row["id"],))


def command(db, args):
    if args.action=="remembered":
        for item in db.execute("SELECT incident,since FROM remembered ORDER BY since DESC"):
            emit(kind="remembered",id=item["incident"],since=item["since"])
        return
    if args.action=="forget":
        with spool.transaction(db):
            if not re.fullmatch("[0-9a-f]{8,32}",args.id) or db.execute(
                    "DELETE FROM remembered WHERE incident LIKE ?",(args.id+"%",)).rowcount!=1:
                raise Problem("unknown_or_ambiguous_incident")
        emit(kind="forgotten",id=args.id,firewall_changed=False)
        return
    with spool.transaction(db):
        row = lookup(db, args.id)
        if args.action == "decide":
            record_answer(db,row,args.answer)
            emit_id, answer = row["id"][:8], args.answer
    if args.action == "decide":
        emit(kind="decision", id=emit_id, answer=answer, firewall_changed=False,
             remembered=answer=="keep",
             **({k:row[k] for k in ("category","target","allows","blocks","apple")}
                if answer == "investigate" else {}))
        return
    decision=db.execute("SELECT outcome FROM decisions WHERE id=?",(row["id"],)).fetchone()
    if decision:
        row["outcome"]=decision[0]
    if db.execute("SELECT 1 FROM sqlite_master WHERE name='task_links'").fetchone():
        task=db.execute("SELECT agent,task,retry FROM task_links WHERE id=?",(row["id"],)).fetchone()
        if task:
            row["work"]=dict(task)
    if args.names:
        import review
        import notice
        row["details"] = notice.describe(row, local=True)
        row["names"] = sorted({item["name"] for items in review.load().values()
                              for item in items if item["app"] == row["app"]})
    emit(kind="incident_review", **row)
