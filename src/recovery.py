"""Single optional coordinator. Events and model responses cannot invoke the writer."""
import json
import os
import sqlite3
import threading
import time

from common import Problem, digest, emit, label
from eligibility import Evidence, FRESH, OWNER_WINDOW, baseline, decode, endpoint, require, select
import desktop
import events
import review
import spool
import studio
import triage

GRACE = 20
RESTART_GAP = 10
RESTART_LIMIT = 3
RESTART_WINDOW = 60
TABLES = """
CREATE TABLE IF NOT EXISTS restart_guard (
    id INTEGER PRIMARY KEY CHECK(id=1), resume REAL NOT NULL);
INSERT OR IGNORE INTO restart_guard VALUES(1,0);
CREATE TABLE IF NOT EXISTS restart_times (completed REAL NOT NULL);
CREATE TABLE IF NOT EXISTS repair_config (
    id INTEGER PRIMARY KEY CHECK(id=1), armed REAL, permits TEXT, heartbeat REAL, issue TEXT);
INSERT OR IGNORE INTO repair_config VALUES(1,0,'[]',0,'');
CREATE TABLE IF NOT EXISTS repairs (
    ref TEXT PRIMARY KEY, incident TEXT, created REAL, state TEXT, receipt TEXT);
"""
RESULTS = {
    "cancelled": "취소 또는 사전 조건 변경. 자동 재시도 없음",
    "failed": "규칙 또는 필터 상태 불확실. 자동 복구 중단, LuLu 상태 확인 필요",
    "blocked_again": "같은 연결 재차단 확인. 해당 연결은 재시도하지 않습니다",
    "readback_only": "규칙 반영 및 확장 활성 확인. 실제 연결 허용은 미확인",
    "allowed_observed": "재시작 후 같은 앱·호스트·포트의 LuLu 허용 판정 확인",
    "notice_failed": "사전 안내 확인 실패. 규칙 변경 없이 중단",
}


def installed():
    import installation
    require(installation.installed() and os.geteuid() != 0, "installed_user_bundle_only")


def active(db):
    row = db.execute("SELECT * FROM repair_config").fetchone()
    if not row["armed"]:
        return None
    return {"since": row["armed"], "permits": json.loads(row["permits"])}


def verified_config():
    cfg = triage.settings()
    return cfg


def status(db):
    config = db.execute("SELECT * FROM repair_config").fetchone()
    latest = [dict(r) for r in db.execute(
        "SELECT incident,created,state,receipt FROM repairs ORDER BY created DESC LIMIT 10")]
    age = round(time.time()-config["heartbeat"], 2) if config["heartbeat"] else None
    locked = blocked(db)
    emit(kind="repair_status", armed=bool(config["armed"]), since=config["armed"],
         baseline_rules=len(json.loads(config["permits"])), heartbeat_age=age,
         issue=config["issue"], locked=bool(locked), attempts=latest,
         **restart_status(db,time.time()))
    return int(bool(locked or (config["armed"] and (config["issue"] or age is None or age > 100))))


def command(action):
    installed()
    with spool.connect(triage.STATE, "desktop") as db:
        db.executescript(TABLES)
        if action in ("arm", "check"):
            verified_config()
            studio.health()
            studio.privileges()
            permits = baseline(decode(review.ARCHIVE.read_bytes()))
            emit(kind="preflight", eligible_baseline=len(permits), cooldown_seconds=RESTART_GAP,
                 restart_limit=RESTART_LIMIT, restart_window_seconds=RESTART_WINDOW,
                 warning_seconds=GRACE, restart_gap_seconds=RESTART_GAP)
            if action == "arm":
                with spool.transaction(db):
                    require(not active(db), "already_armed")
                    db.execute("UPDATE repair_config SET armed=?,permits=?,issue=''",
                               (time.time(), json.dumps(permits)))
                return
        if action == "off":
            db.execute("UPDATE repair_config SET armed=0, permits='[]',issue=''")
        return status(db)


def retry_endpoint(raw, first, msg):
    """A numeric first peer may later be blocked by an exact DNS rule.
    Require the same boot, signed sender, app and literal peer. Never guess from timestamps.
    """
    import ipaddress
    try:
        ipaddress.ip_address(msg[2].rpartition(":")[0].strip("[]"))
    except ValueError:
        return None
    matches = set()
    for line in raw.splitlines():
        row = json.loads(line)
        if any(row.get(k)!=first[k] for k in ("bootUUID","processID","processImagePath")):
            continue
        match = events.MESSAGE.fullmatch(row["eventMessage"])
        if not match or match[1]!=msg[1] or match[2]!=msg[2] or match[3]=="(null)":
            continue
        rule = events.RULE.fullmatch(match[3])
        if (not rule or rule[1]!=msg[1] or rule[4]!="4" or not events.consistent(msg[2],rule[2],rule[3])
                or row["machTimestamp"]<=first["machTimestamp"]):
            raise Problem("conflicting_peer")
        matches.add((rule[2]+":"+rule[3],match[3]))
    require(len(matches)<=1,"ambiguous_peer")
    return next(iter(matches),None)


def possible_auto(db,event):
    """Wait for model votes only if an automatic repair is plausible."""
    from eligibility import prior, token
    try:
        armed=active(db)
        if not armed or event.at<armed["since"] or blocked(db):
            return False
        rules=[r for r in decode(review.ARCHIVE.read_bytes())
               if not r.get("isDisabled") and digest(r["path"])==event.app]
        for r in rules:
            if r["action"]!=0 or r["type"]!=4:
                continue
            peer=r["endpointAddr"]+":"+r["endpointPort"]
            if digest(peer)!=event.recovery_peer:
                continue
            host,port=endpoint(peer)
            return any(prior(p) and p["key"]==r["key"] and token(p) in armed["permits"]
                       and p.get("endpointAddr") in (host,"*") and p.get("endpointPort") in (port,"*")
                       for p in rules)
    except (Problem, OSError, sqlite3.Error, KeyError, ValueError, TypeError):
        pass
    return False


def evidence(incident, now, *, grant=False, snapshot=None, local=False):
    # Re-read trusted records independently. Do not accept a caller-provided path or host.
    window = OWNER_WINDOW if grant else FRESH
    raw = snapshot if snapshot is not None else events.snapshot(min(window, max(5, int(now-incident["first"])+5)))
    records = events.parse(raw, time.time())
    keys = {r.key for r in records if r.app == incident["app"] and r.target == "other"
            and incident["first"] == r.at <= now and now-r.at <= window}
    for line in raw.splitlines():
        row = json.loads(line)
        msg = events.MESSAGE.fullmatch(row.get("eventMessage", ""))
        if not msg or digest(msg[1]) != incident["app"]:
            continue
        key = digest(f"{row['bootUUID']}:{row['machTimestamp']}:{incident['app']}")
        if key not in keys:
            continue
        # Bind to the exact reviewed first block, even after the overlap keys expire.
        if digest("incident:" + key) != incident["id"]:
            continue
        try:
            peer, detail = msg[2],msg[3]
            if grant and detail=="(null)":
                peer,detail = retry_endpoint(raw,row,msg) or (peer,detail)
            elif grant:
                rule = events.RULE.fullmatch(msg[3])
                if (not rule or rule[1]!=msg[1] or rule[4]!="4"
                        or not events.consistent(peer,rule[2],rule[3])):
                    continue
                peer = rule[2]+":"+rule[3]
            if local:
                from eligibility import local_endpoint
                require(grant and peer==msg[2],"local_peer_changed")
                host,port=local_endpoint(peer)
            else:
                host, port = endpoint(peer, grant=grant)
        except Problem:
            continue
        at = next(r.at for r in records if r.key == key)
        yield Evidence(at, msg[1], host, port, row["processID"], row["processImagePath"], detail,
                       msg[2].rpartition(":")[0].strip("[]").lower() if grant else "")


def candidate(incident, armed, now, *, grant=False, snapshot=None):
    raw = review.ARCHIVE.read_bytes()
    rules = decode(raw)
    hits = [r for r in rules if r["type"] == 4 and r["action"] == 0 and not r.get("isDisabled")
            and digest(r["path"]) == incident["app"]]
    if not hits:
        return None
    if not grant and not any(r["action"]==1 and digest(r["path"])==incident["app"] for r in rules):
        return None
    for ev in evidence(incident, now, grant=grant, snapshot=snapshot):
        if not any((r.get("endpointAddr"), r.get("endpointPort")) == (ev.host, ev.port)
                   for r in hits):
            continue
        return select(raw, ev, studio.identity(ev.path), armed, now, grant=grant)
    return None


def restart_wait(db,now):
    return max(0,db.execute("SELECT resume FROM restart_guard WHERE id=1").fetchone()[0]-now)


def blocked(db,ref=None):
    # A re-block after successful filter and rule readback is specific to one ref.
    # An interrupted write or an uncertain filter state still stops every writer.
    return bool(db.execute("""SELECT 1 FROM repairs WHERE ref=? OR
        state IN ('announcing','applying','observing','failed') LIMIT 1""",(ref,)).fetchone())


def record_restart(db,now):
    """One completion per physical restart, including a multi-rule batch."""
    db.execute("DELETE FROM restart_times WHERE completed<=?",(now-RESTART_WINDOW,))
    db.execute("INSERT INTO restart_times VALUES(?)",(now,))
    times=[r[0] for r in db.execute("SELECT completed FROM restart_times ORDER BY completed DESC LIMIT ?",
                                    (RESTART_LIMIT,))]
    resume=max(now+RESTART_GAP,times[-1]+RESTART_WINDOW if len(times)==RESTART_LIMIT else 0)
    db.execute("UPDATE restart_guard SET resume=max(resume,?) WHERE id=1",(resume,))


def restart_status(db,now):
    count=db.execute("SELECT count(*) FROM restart_times WHERE completed>?",(now-RESTART_WINDOW,)).fetchone()[0]
    wait=restart_wait(db,now)
    return dict(restart_wait_seconds=round(wait,1),restart_gap_seconds=RESTART_GAP,
                restart_limit=RESTART_LIMIT,restart_window_seconds=RESTART_WINDOW,
                restarts_in_window=count,restart_guard=("locked" if blocked(db) else
                "burst" if wait and count>=RESTART_LIMIT else "spacing" if wait else "ready"))


def other_restart(db,ident,now):
    # Called inside the same BEGIN IMMEDIATE as the click claim. The decision
    # covers the interval before the Slack warning has been acknowledged.
    return bool(db.execute("""SELECT 1 FROM repairs WHERE state IN ('announcing','applying','observing')
      UNION ALL SELECT 1 FROM owner_requests o JOIN buttons b ON b.incident=o.incident
      WHERE o.incident!=? AND o.deadline>? AND o.state!='closed' AND b.updated=0
      AND b.decision IN ('allow','restore_now','restore') LIMIT 1""",(ident,now)).fetchone())


def reserve(db, plan, incident, armed, now, *, local=False):
    with spool.transaction(db):
        if restart_wait(db,now) or active(db) != armed or blocked(db,plan.ref):
            return False
        if local:
            if (other_restart(db,incident,now) or db.execute(
                    "SELECT 1 FROM buttons WHERE incident=? AND decision IS NOT NULL AND updated=0",
                    (incident,)).fetchone()):
                return False
            if not db.execute("""UPDATE routing SET state='recovery',changed=?
                    WHERE id=? AND state='question' AND lane='other' AND answer_deadline>?
                    AND NOT EXISTS (SELECT 1 FROM remembered m WHERE m.scope=routing.scope)""",
                    (now,incident,now)).rowcount:
                return False
            db.execute("UPDATE owner_requests SET state='closed' WHERE incident=?",(incident,))
            db.execute("UPDATE buttons SET updated=1 WHERE incident=?",(incident,))
        else:
            if plan.grant and not db.execute("""SELECT 1 FROM buttons WHERE incident=?
                    AND decision='allow' AND updated=0 AND expires>?""", (incident,now)).fetchone():
                return False
            if not db.execute("""UPDATE routing SET state='recovery',changed=?
                              WHERE id=? AND ((?=0 AND state='candidate') OR (state='requested' AND EXISTS (
                              SELECT 1 FROM owner_requests WHERE incident=? AND state='requested'
                              AND proof=? AND deadline>?)))""",
                              (now,incident,plan.grant,incident,proof(plan),now)).rowcount:
                return False
        db.execute("UPDATE incidents SET status='recovery' WHERE id=?", (incident,))
        db.execute("UPDATE reviews SET dm='warning' WHERE id=?", (incident,))
        db.execute("INSERT INTO repairs VALUES(?,?,?,'announcing','pending')",
                   (plan.ref, incident, now))
        return True


def execute(db, plan, incident, armed, cfg, *, direct=False, local=False):
    if not direct:
        studio.recheck(plan, armed)
    if not reserve(db, plan, incident, armed, time.time(),local=local):
        return
    def live():
        return (active(db) == armed and triage.settings() == cfg
                and 0 <= time.time() - plan.evidence.at < plan.lifetime)
    def save(state, receipt):
        db.execute("UPDATE repairs SET state=?,receipt=? WHERE ref=?", (state, receipt, plan.ref))
    tag = "#" + incident[:8]
    title = label(plan.evidence.path)[:30]
    result = "notice_failed"
    try:
        notice = (f"luluctl · {tag} 기존 허용 복구 예정\n서명과 호스트·포트가 기존 허용과 일치합니다. "
                  f"새 자동 차단 1건만 비활성화하려고 {GRACE}초 후 LuLu 앱과 필터를 한 번 재시작합니다. "
                  "잠시 필터링이 중단될 수 있습니다. 취소하려면 `luluctl repair off`")
        # A direct request is queued only after the in-place warning is acknowledged.
        warning = ("Slack에서 승인한 규칙 적용으로 지금 LuLu 재시작" if direct
                   else f"기존 허용과 충돌. {GRACE}초 뒤 LuLu 재시작")
        if live() and (local or ((direct or not cfg["dm"] or triage.send(cfg["dm"], notice) == "sent")
                and desktop.submit(digest("warn"+incident),f"{title[:24]} · {warning}") == "native")):
            result = "cancelled"
            if not direct:
                time.sleep(GRACE)
            if live():
                if not direct:
                    studio.recheck(plan, armed)
                save("applying", "pending")
                result = "failed"
                new = studio.apply(plan, armed, live)
                with spool.transaction(db):
                    record_restart(db,time.time())
                if direct:
                    save("observing", "pending")
                result = studio.observe(plan, new)
                require(studio.health()[1] == new and studio.confirmed(plan), "unstable")
    except Exception:
        if result not in ("notice_failed", "cancelled"):
            result = "failed"
    if local:
        with spool.transaction(db):
            save(result,"cli")
            db.execute("UPDATE routing SET state=?,changed=? WHERE id=?",(result,time.time(),incident))
            db.execute("UPDATE incidents SET status='answered' WHERE id=?",(incident,))
            db.execute("UPDATE reviews SET dm='cli' WHERE id=?",(incident,))
        return result
    save(result, "unconfirmed")
    if direct:
        return  # The authenticated callback updates the original DM.
    receipt = "unconfirmed"
    if cfg["dm"] and result != "notice_failed" and triage.settings() == cfg:
        receipt = triage.send(cfg["dm"], f"luluctl · {tag} {RESULTS[result]}. 자동 재시도 없음.")
        save(result, receipt)
    if receipt != "sent":
        desktop.submit(digest("result"+incident), tag + " " + RESULTS[result])


def poll(db, armed, now):
    cfg = verified_config()
    if db.execute("SELECT 1 FROM owner_requests WHERE state='requested'").fetchone():
        if process_owner_request(db,armed,cfg):
            return
    import services
    if services.poll(db,armed,now,cfg):
        return
    if restart_wait(db,now) or blocked(db):
        return
    # AI can veto. It can never expand the frozen rule set or supply arguments.
    for row in db.execute("""SELECT i.id,i.first,i.app FROM incidents i JOIN reviews r ON i.id=r.id
            JOIN routing q ON q.id=i.id
            WHERE i.first>=? AND q.state='candidate' AND i.status='reviewing'
            AND r.done=1 AND r.policy=? AND r.dm='waiting'
            AND r.apple IN ('verify','narrow') AND EXISTS (SELECT 1 FROM decisions d WHERE d.id=i.id
                    AND d.outcome='candidate' AND d.vote='notify' AND d.signal IN ('functional','dns'))
            AND r.target='other' ORDER BY i.first DESC""",
            (max(now-FRESH+GRACE, armed["since"]), triage.fingerprint(cfg))).fetchall():
        import routing
        try:
            plan = candidate(row, armed, now)
            if plan:
                execute(db, plan, row["id"], armed, cfg)
        finally:
            # No reservation means the owner still deserves one question.
            routing.transition(db, row["id"], "candidate", "ask", "reviewing")
        break


def worker():
    with spool.connect(triage.STATE, "desktop") as db:
        while True:
            issue = ""
            armed = None
            try:
                armed = active(db)
                if armed:
                    poll(db, armed, time.time())
            except Problem as exc:
                issue = str(exc)
            except Exception:
                issue = "recovery_check_failed"
            try:
                db.execute("UPDATE repair_config SET heartbeat=?,issue=?", (time.time(), issue))
            except sqlite3.Error:
                emit(error=True, issue="repair_heartbeat_failed")
            # Read-only wake checks keep the four-second heartbeat off the click path.
            for _ in range(20):
                if triage.service_ready.wait(0.2):
                    triage.service_ready.clear()
                    break
                try:
                    if armed and db.execute("SELECT 1 FROM owner_requests WHERE state='requested'").fetchone():
                        break
                except sqlite3.Error:
                    break  # Surface the issue on the next supervised poll.


def start(db):
    installed()
    db.executescript(TABLES)
    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    return thread


def proof(plan):
    fields = [plan.before,plan.uid,plan.ref,plan.evidence.pid]
    if plan.grant:
        fields.extend(["owner-allow-v4", plan.evidence.path, plan.evidence.at, plan.evidence.sender, plan.evidence.peer])
    return digest(json.dumps(fields))


def reviewed_restore(db,row,cfg):
    # Manual restoration still needs completed reviews and a fresh, independently
    # verified prior permission. A model vote never constitutes consent.
    if row["done"]!=1 or row["apple"] not in ("keep","verify","narrow"):
        return False
    if not cfg.get("decision"):
        return True
    import decision
    evidence=db.execute("""SELECT d.model,d.vote,d.signal,d.outcome,r.policy FROM decisions d
          JOIN reviews r USING(id) WHERE d.id=?""",(row["id"],)).fetchone()
    return bool(evidence and evidence["policy"]==triage.fingerprint(cfg)
                and decision.remote(cfg["decision"],evidence["model"])
                and cfg["decision"]["model"] in ("auto",evidence["model"])
                and evidence["vote"] in ("notify","observe")
                and evidence["signal"] in ("functional","dns","unknown")
                and evidence["outcome"] in ("notify","candidate"))


def owner_offer(db,row,cfg,displayed=None, *, grant=False, snapshot=None, return_plan=False):
    """Read-only. A grant is never returned by the automatic candidate path."""
    now=time.time()
    try:
        armed=active(db)
        window = OWNER_WINDOW if grant else FRESH
        if (not armed or (return_plan and restart_wait(db,now)) or not cfg.get("owner_details") or row["first"]<armed["since"]
                or row["target"]!="other" or row["first"]+window-GRACE-15<=now):
            return None
        if not grant and not reviewed_restore(db,row,cfg):
            return None
        plan=candidate(row,armed,now,grant=grant,snapshot=snapshot)
        if not plan or blocked(db,plan.ref):
            return None
        if displayed is not None and f"`{plan.evidence.host}:{plan.evidence.port}`" not in displayed:
            return None
        if studio.health()[1]!=(plan.evidence.pid,plan.evidence.sender):
            return None
        if grant:
            import notice
            app = notice.app_title(plan.evidence.path,False)
            identifier = plan.key.split(":",1)[0]
            if len(identifier)>110 or not notice.safe_identifier(identifier):
                return None
            studio.grant_preflight(plan)
            if return_plan:
                return plan
            return (proof(plan),row["first"]+window-GRACE-10,
                    f"{plan.evidence.host}:{plan.evidence.port}", app or identifier, identifier)
        if return_plan:
            return plan
        # The exact service was matched to the displayed first destination above.
        if displayed is None:
            return None
        return proof(plan),row["first"]+FRESH-GRACE-10,f"{plan.evidence.host}:{plan.evidence.port}"
    except (Problem,OSError,ValueError,KeyError,TypeError,sqlite3.Error):
        return None


def process_owner_request(db,armed,cfg):
    row=db.execute("""SELECT i.id,i.first,i.app,o.proof,o.deadline,r.policy,r.dm,r.done,r.target,
                     r.apple,b.decision FROM owner_requests o JOIN incidents i ON i.id=o.incident
                     JOIN routing q ON q.id=i.id JOIN reviews r ON r.id=i.id
                     JOIN buttons b ON b.incident=i.id
                     WHERE q.state='requested' AND o.state='requested' AND b.decision IN ('restore','restore_now','allow') AND b.updated=0
                     AND b.expires>? ORDER BY o.deadline LIMIT 1""",(time.time(),)).fetchone()
    if not row:
        return False
    ident=row["id"]
    try:
        if (row["policy"]!=triage.fingerprint(cfg) or row["dm"]!="sent"
                or row["deadline"]<=time.time() or active(db)!=armed):
            return True
        grant = row["decision"]=="allow"
        plan=owner_offer(db,row,cfg,grant=grant,return_plan=True)
        if plan and plan.grant==grant and proof(plan)==row["proof"]:
            direct=grant or row["decision"]=="restore_now"
            execute(db,plan,ident,armed,cfg,direct=direct)
    finally:
        with spool.transaction(db):
            db.execute("UPDATE owner_requests SET state='closed' WHERE incident=?",(ident,))
            db.execute("UPDATE routing SET state='question' WHERE id=? AND state='requested'",(ident,))
    return True


def terminal(args):
    """Preview by default. Reconstruct the exact same proposal before reservation."""
    import buttons, routing
    installed()
    with spool.connect(triage.STATE,"desktop") as db:
        require(db.execute("SELECT source FROM config").fetchone()[0]=="unified-log","live_source_required")
        db.executescript(TABLES)
        db.execute(buttons.SCHEMA)
        cfg=verified_config()
        armed=active(db)
        require(armed,"repair_not_armed")
        now=time.time()
        row=routing.lookup(db,args.id)
        require(row["state"]=="question" and row["answer_deadline"]>now,"no_open_question")
        require(row["lane"]=="other" and row["target"]=="other","protected_or_unverified")
        plan=candidate(row,armed,now,grant=args.answer=="allow")
        require(plan,"no_verified_passive_rule")
        _,ext,raw=studio.recheck(plan,armed)
        studio.prepare(raw,ext,"grant" if plan.grant else "restore",[plan.uid])
        require(not restart_wait(db,now) and not other_restart(db,row["id"],now)
                and not blocked(db,plan.ref),"restart_locked")
        ev=plan.evidence
        confirm=digest(json.dumps([row["id"],args.answer,proof(plan),armed["since"],triage.fingerprint(cfg)]))
        if not args.confirm:
            emit(kind="preview",id=row["id"],action=args.answer,app=label(ev.path),
                 identifier=plan.key.split(":",1)[0],endpoint=ev.host+":"+ev.port,
                 expires=ev.at+plan.lifetime,confirm=confirm,firewall_changed=False,
                 warning="One LuLu restart may briefly interrupt filtering. Applies to this signed identity and endpoint.")
            return
        require(confirm==args.confirm,"preview_changed")
        emit(kind="restart_notice",id=row["id"],action=args.answer,
             warning="Applying approved rule. One restart may briefly interrupt filtering.")
        result=execute(db,plan,row["id"],armed,cfg,direct=True,local=True)
        require(result,"reservation_failed")
        emit(kind="decision_result",id=row["id"],state=result,detail=RESULTS[result])
        return int(result not in ("readback_only","allowed_observed"))
