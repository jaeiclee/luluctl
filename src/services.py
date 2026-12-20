"""Local coordinator for opt-in, independently verified first-contact grants."""
from dataclasses import replace
import hashlib
import os
import time

import brew_apply
import decision
import preferences
import desktop
import eligibility
import events
import recovery
import review
import service_policy as policy
import spool
import studio
import triage
from common import digest,emit
from eligibility import require


# Only independently verified new services use the shorter notice.
NOTICE_SECONDS = preferences.DEFAULTS["notice_seconds"]


def command(action):
    if action=="inventory":
        import homelab
        return homelab.command()
    recovery.installed()
    with spool.connect(triage.STATE,"desktop") as db:
        db.executescript(recovery.TABLES)
        policy.install(db)
        if action=="enable":
            cfg=recovery.verified_config()
            require(cfg.get("decision"),"requires_model")
            decision.validate(cfg["decision"])
            studio.health()
            studio.privileges()
            with spool.transaction(db):
                require(recovery.active(db),"repair_not_armed")
                db.execute("UPDATE service_config SET since=? WHERE since=0",(time.time(),))
        elif action=="off":
            db.execute("UPDATE service_config SET since=0")
        start=policy.since(db)
        rows=[dict(r) for r in db.execute("""SELECT substr(id,1,8) incident,role,state,changed,
              review_ms,notice_ms,preflight_ms,commit_ms,total_ms
              FROM service_queue LEFT JOIN service_latency USING(id) ORDER BY changed DESC LIMIT 12""")]
        emit(kind="service_status",enabled=bool(start),since=start,armed=bool(recovery.active(db)),
             notice_seconds=preferences.read()["notice_seconds"],restart_available=brew_apply.free(db,time.time()),
             **recovery.restart_status(db,time.time()),recent=rows)
        return 0


def stage(raw,matches,ext):
    require(0<len(matches)<=8,"service_batch_size")
    last=raw
    ids=[]
    for match in matches:
        plan=match.plan
        require(plan.before==hashlib.sha256(raw).hexdigest(),"changed_archive")
        studio.grant_preflight(plan)
        ids.append(plan.uid)
        job,current=studio.prepare(raw,ext,"grant",ids.copy())
        # Check each individual append against the previous prefix of this job.
        last=studio.rule_writer.render(raw,dict(job,items=ids[:-1])) if len(ids)>1 else raw
        eligibility.check_append(last,current,replace(plan,before=hashlib.sha256(last).hexdigest()),
                                 local_path=bool(match.binding and plan.key==plan.evidence.path))
    verify(raw,current,matches)
    return job,current


def verify(before,after,matches):
    old={r["uuid"]:r for r in eligibility.decode(before)}
    new=eligibility.decode(after)
    ids={r["uuid"]:r for r in new}
    require(len(ids)==len(new)==len(old)+len(matches),"grant_count")
    for uid,r in old.items():
        require(ids.pop(uid,None)==r,"changed_rule")
    for m in matches:
        p=m.plan
        rule=next(r for r in reversed(new) if r["key"]==p.key and
                  r.get("endpointAddr")==p.evidence.host and r.get("endpointPort")==p.evidence.port)
        path_ok=(m.binding and p.key==p.evidence.path and rule["action"]==1 and
                 rule["type"]==3 and eligibility.permanent(rule))
        require(ids.pop(rule["uuid"],None)==rule and (eligibility.prior(rule) or path_ok)
                and rule["path"]==p.evidence.path and rule["scope"]==1 and
                rule.get("protocol") is None,"grant_readback")


def warning_text(role,delay):
    purpose={"task_get":"에이전트 조회","home_web":"홈랩 웹","home_api":"홈랩 API","home_inference":"홈랩 AI",
             "registry":"저장소","update":"업데이트","login":"로그인","api":"API","download":"다운로드"}
    why=purpose.get(role,"서비스")
    message=f"{why} 허용 · {delay}초 후 LuLu 재시작 1회 · 필터 일시 중단 · luluctl services off"
    require(len(message)<=64,"notice_too_long")
    return message


def finish(db,ident,state):
    now=time.time()
    ok=state=="allowed"
    failed=state=="failed"
    task=db.execute("SELECT 1 FROM service_queue WHERE id=? AND role='task_get'",(ident,)).fetchone()
    if task and not (ok or failed):
        # A notice delivery failure or a restart guard is not an owner decision.
        db.execute("UPDATE service_queue SET state=?,changed=? WHERE id=?",(state,now,ident))
        db.execute("UPDATE decisions SET outcome='task_stopped',changed=? WHERE id=?",(now,ident))
        db.execute("UPDATE routing SET state='quiet',changed=? WHERE id=? AND state='service_pending'",(now,ident))
        db.execute("UPDATE incidents SET status='quiet' WHERE id=?",(ident,))
        db.execute("UPDATE reviews SET dm='quiet' WHERE id=?",(ident,))
        return
    result="service_allowed" if ok else "service_failed" if failed else "notify"
    db.execute("UPDATE service_queue SET state=?,changed=? WHERE id=?",(state,now,ident))
    db.execute("UPDATE decisions SET outcome=?,changed=? WHERE id=?",(result,now,ident))
    db.execute("UPDATE routing SET state=?,changed=? WHERE id=? AND state IN ('service_pending','recovery')",
               (result if ok or failed else "ask",now,ident))
    db.execute("UPDATE incidents SET status=? WHERE id=?",("quiet" if ok or failed else "reviewing",ident))
    db.execute("UPDATE reviews SET dm=? WHERE id=?",("quiet" if ok or failed else "waiting",ident))
    if ok or failed:
        db.execute("UPDATE repairs SET state=?,receipt='native' WHERE incident=? AND state='applying'",
                   ("readback_only" if ok else "failed",ident))
    else:
        triage.delivery_ready.set()


def pending(db):
    return db.execute("""SELECT s.id,s.proof,s.role,s.changed queued,i.first,i.app,r.target,r.policy,d.model,d.vote,
        q.lane,d.signal FROM service_queue s JOIN incidents i USING(id) JOIN reviews r USING(id)
        JOIN routing q USING(id) JOIN decisions d USING(id)
        WHERE s.state='pending' AND q.state='service_pending' AND d.outcome='service_pending'
        AND r.done=1 AND r.dm='waiting' AND i.status='reviewing' ORDER BY i.first LIMIT 8""").fetchall()


def recheck(db,rows,cfg,armed,start,expected,raw):
    snapshot=events.snapshot(min(125,max(5,int(time.time()-min(r["first"] for r in rows))+5)))
    batch={}
    refs=set()
    for row in rows:
        if (row["policy"]!=triage.fingerprint(cfg) or not decision.service_model(cfg,row["model"])
                or row["vote"]!="expected" or row["lane"]!="other"
                or (row["signal"] not in ("functional","unknown","numeric")
                    and not (row["signal"]=="mixed" and row["role"]=="task_get"))):
            continue
        match=policy.inspect(row,armed,start,time.time(),raw,snapshot,expected[1])
        if (not match or not preferences.permits(cfg,match.role) or match.proof!=row["proof"] or match.role!=row["role"]
                or match.plan.ref in refs or db.execute("SELECT 1 FROM repairs WHERE ref=?",
                                                         (match.plan.ref,)).fetchone()):
            continue
        refs.add(match.plan.ref)
        batch[row["id"]]=match
    return batch


def poll(db,armed,now,cfg):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE name='service_queue'").fetchone():
        return False
    rows=pending(db)
    if not rows:
        return False
    delay=cfg.get("policy",preferences.DEFAULTS)["notice_seconds"]
    start=policy.since(db)
    token=digest("service:"+rows[0]["id"])
    with spool.transaction(db):
        # Keep fresh approvals in the existing queue through a short spacing
        # interval. Recheck everything, including the filter PID, on the next poll.
        wait=recovery.restart_wait(db,now)
        if wait and start and recovery.active(db)==armed and not recovery.blocked(db):
            for row in rows:
                if now+wait+delay>=min(row["queued"]+60,row["first"]+policy.FRESH_LIMIT):
                    finish(db,row["id"],"guard")
                    if row["role"]=="task_get":
                        import tasks
                        tasks.finish(row["id"],False)
            return True
        if not (start and cfg.get("decision") and
                recovery.active(db)==armed and brew_apply.free(db,now)):
            for row in rows:
                finish(db,row["id"],"guard")
                if row["role"]=="task_get":
                    import tasks
                    tasks.finish(row["id"],False)
            return False
        # Hold the same durable restart lock as Brew and owner actions during notice.
        db.execute("INSERT INTO repairs VALUES(?,?,?,'announcing','pending')",(token,token,now))
    batch={}
    marked=False
    committing=None
    result="cancelled"
    def live():
        return (policy.since(db)==start and recovery.active(db)==armed and triage.settings()==cfg
                and all(0<=time.time()-m.plan.evidence.at<eligibility.FRESH for m in batch.values()))
    def unchanged():
        for m in batch.values():
            ev=m.plan.evidence
            if m.role=="task_get":
                import tasks
                tasks.confirm(ev,m.binding)
            elif m.binding:
                import homelab
                # Network checks must finish before interrupting the firewall.
                proof=homelab.attest(ev,live=not marked)
                require(proof==(m.identity,m.fingerprint,m.role,m.binding if not marked else ""),
                        "home_service_changed")
            else:
                require(policy.provenance(ev.path,ev.host,ev.at)==(m.identity,m.fingerprint,m.role),
                        "service_changed")
    def mark():
        nonlocal marked,committing
        backup=triage.STATE/("services-before-"+token+".plist")
        with backup.open("xb") as f:
            os.fchmod(f.fileno(),0o600)
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        with spool.transaction(db):
            require(live(),"cancelled")
            require(db.execute("DELETE FROM repairs WHERE ref=? AND state='announcing'",(token,)).rowcount,
                    "reservation_lost")
            require(brew_apply.free(db,time.time()),"busy")
            valid={r["id"]:r for r in pending(db)}
            for ident,m in batch.items():
                row=valid[ident]
                require(row["proof"]==m.proof and row["policy"]==triage.fingerprint(cfg)
                        and row["vote"]=="expected" and decision.service_model(cfg,row["model"])
                        and not db.execute("SELECT 1 FROM routing JOIN remembered USING(scope) WHERE id=?",
                                           (ident,)).fetchone(),"review_changed")
                db.execute("INSERT INTO repairs VALUES(?,?,?,'applying','native')",
                           (m.plan.ref,ident,time.time()))
                db.execute("UPDATE service_queue SET state='applying' WHERE id=?",(ident,))
                db.execute("UPDATE routing SET state='recovery',changed=? WHERE id=?",(time.time(),ident))
                db.execute("UPDATE incidents SET status='recovery' WHERE id=?",(ident,))
        marked=True
        committing=time.time()
    try:
        expected=studio.health()
        studio.privileges()
        require(live(),"cancelled")
        require(all(r["policy"]==triage.fingerprint(cfg) and r["first"]>=start
                    and now-r["first"]<policy.FRESH_LIMIT for r in rows),"expired_review")
        warning=warning_text(rows[0]["role"] if len(rows)==1 else None,delay)
        result="notice_failed"
        require(desktop.submit(token,warning)=="native","notice_failed")
        result="cancelled"
        announced=time.time()
        time.sleep(delay)
        require(live() and 0<=time.time()-now<60,"cancelled")
        # Include new, independently reviewed connections arriving during grace.
        rows=pending(db)
        require(rows,"expired_batch")
        raw=review.ARCHIVE.read_bytes()
        batch=recheck(db,rows,cfg,armed,start,expected,raw)
        require(batch,"no_verified_services")
        matches=list(batch.values())
        job,after=stage(raw,matches,expected[1])
        _,started=brew_apply.commit_batch(raw,expected,live,mark,job,after,unchanged,
                                         lambda a,b:verify(a,b,matches))
        require(started,"filter_unconfirmed")
        result="allowed"
    except Exception:
        if marked:
            result="failed"
    with spool.transaction(db):
        if not marked:
            db.execute("DELETE FROM repairs WHERE ref=? AND state='announcing'",(token,))
        else:
            recovery.record_restart(db,time.time())
        for row in rows:
            ident=row["id"]
            if marked and ident in batch:
                finish(db,ident,result)
                done=time.time()
                # Windows can overlap when another service joins during the warning.
                times=(row["queued"]-row["first"],max(0,announced-row["queued"]),
                       max(0,committing-max(announced+delay,row["queued"])),
                       done-committing,done-row["first"])
                db.execute("INSERT OR REPLACE INTO service_latency VALUES(?,?,?,?,?,?)",
                           (ident,*(max(0,round(t*1000)) for t in times)))
            elif db.execute("SELECT 1 FROM service_queue WHERE id=? AND state='pending'",(ident,)).fetchone():
                finish(db,ident,"changed" if marked else result)
    import tasks
    for row in rows:
        if row["role"]=="task_get":
            tasks.finish(row["id"],marked and row["id"] in batch and result=="allowed")
    if result=="failed":
        desktop.submit(digest(token+"failure"),"서비스 허용 결과 불확실 · 자동 변경 중단, LuLu 규칙과 필터 확인 필요")
    return True
