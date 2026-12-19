"""Supervised migration of approved Homebrew rules via the pinned pinned writer."""
from pathlib import Path
from datetime import datetime
import hashlib
import json
import os
import plistlib
import signal
import tempfile
import threading
import time
import uuid

import bottle
import brew
import desktop
import eligibility
import events
import history_scope
import recovery
import review
import spool
import studio
import triage
from common import Problem,digest,emit
from eligibility import require


def confirmed_passive(r,ext):
    now=time.time()
    raw=events.snapshot(eligibility.FRESH)
    keys={e.key for e in events.parse(raw,time.time()) if e.app==digest(r["path"]) and
          e.target=="other" and now-eligibility.FRESH<=e.at<=now+1}
    for line in raw.splitlines():
        item=json.loads(line)
        if (item.get("processID"),item.get("processImagePath"))!=ext:
            continue
        m=events.MESSAGE.fullmatch(item.get("eventMessage",""))
        if not m or m[1]!=r["path"]:
            continue
        key=digest(f"{item['bootUUID']}:{item['machTimestamp']}:{digest(m[1])}")
        if key not in keys:
            continue
        rule=events.RULE.fullmatch(m[3])
        if rule and (rule[1],rule[2],rule[3],rule[4])==(m[1],r["endpointAddr"],r["endpointPort"],"4"):
            return True
        if m[3]=="(null)" and m[2]==r["endpointAddr"]+":"+r["endpointPort"]:
            return True
    return False


def final_check(before,after,moves):
    old=eligibility.decode(before)
    new=eligibility.decode(after)
    ids={r["uuid"]:r for r in new}
    require(len(new)==len(ids),"duplicate_rule")
    disabled={s[-1] for m in moves for s in m.steps if s[0]=="disable"}
    for r in old:
        require(ids.pop(r["uuid"],None)==(dict(r,isDisabled=1) if r["uuid"] in disabled else r),
                "unrelated_rule_change")
    require(len(ids)==sum(s[0]=="add" for m in moves for s in m.steps),"unexpected_rule_count")
    for r in ids.values():
        require(r["type"]==3 and r["scope"]==1 and str(uuid.UUID(r["uuid"]))==r["uuid"].lower()
                and r["path"]==r["key"] and eligibility.permanent(r),"invalid_new_rule")
    def semantics(rules,p):
        return sorted((r["action"],r["endpointAddr"],r["endpointPort"]) for r in brew.policy(rules,str(p)))
    for m in moves:
        for src,dest in m.files:
            require(semantics(old,src)==semantics(new,dest) and
                    not any(x[0] for x in semantics(new,src)),"scope_changed")


def normalized(data,start):
    archive=plistlib.loads(data)
    objects=archive["$objects"]
    for r in objects[start:]:
        if not isinstance(r,dict) or not ("uuid" in r and "action" in r):
            continue
        require(int(r["uuid"])>=start and int(r["creation"])>=start,"unexpected_reference")
        objects[int(r["uuid"])]="new"
        objects[int(r["creation"])]["NS.time"]=0.0
    return hashlib.sha256(plistlib.dumps(archive,fmt=plistlib.FMT_BINARY)).digest()


def stage(raw,moves,ext):
    ids={r["uuid"]:r for r in eligibility.decode(raw)}
    steps=[s for m in moves for s in m.steps]
    require(0<len(steps)<=64,"batch_too_large")
    start=len(plistlib.loads(raw)["$objects"])
    checks=[]
    with tempfile.TemporaryDirectory() as folder:
        target=Path(folder)/"rules.plist"
        target.write_bytes(raw)
        for s in steps:
            if s[0]=="disable" and ids[s[-1]]["action"]==0:
                require(confirmed_passive(ids[s[-1]],ext),"unproven_passive")
            studio.run("/usr/bin/sudo","-n","-l",*studio.writer(),*s)
            out,_=studio.run(*studio.writer(),"--file",str(target),*s)
            require(("OK:" if s[0]=="add" else "disabled uuid=") in out,"writer_refused")
            checks.append(normalized(target.read_bytes(),start))
        final_check(raw,target.read_bytes(),moves)
    return steps,start,checks


def unchanged(moves):
    for m in moves:
        require(bottle.current(m.name)==m.keg and bottle.receipt(m.keg)==m.installed,"package_changed")
        for _,p in m.files:
            require(history_scope.fingerprint(p,time.time())==m.hashes[bottle.binary(p)],"binary_changed")


def filter_started(ext,since):
    """Process existence precedes filter readiness. Require this launch's own marker."""
    pid,image=ext
    for attempt in range(12):
        try:
            raw=studio.run("/usr/bin/log","show","--style","ndjson","--last","60s","--predicate",
                f'processID == {int(pid)} AND subsystem == "com.objective-see.lulu" AND eventMessage == "filter started"',
                timeout=3)[0]
            for line in raw.splitlines():
                record=json.loads(line)
                if (record.get("processID")==pid and record.get("processImagePath")==image
                        and record.get("subsystem")=="com.objective-see.lulu"
                        and record.get("eventMessage")=="filter started"
                        and since<=datetime.fromisoformat(record["timestamp"]).timestamp()<=time.time()+1):
                    return True
        except (Problem,ValueError,TypeError,KeyError,AttributeError,OSError,OverflowError):
            return False
        if attempt<11:
            time.sleep(1)
    return False


def apply(raw,moves,expected,live,mark):
    gui,ext=expected
    studio.privileges()
    steps,start,checks=stage(raw,moves,ext)
    return commit_batch(raw,expected,live,mark,steps,start,checks,
                        lambda:unchanged(moves),lambda a,b:final_check(a,b,moves))


def commit_batch(raw,expected,live,mark,steps,start,checks,unchanged_check,verify):
    """Only preflighted steps with an independent expected archive after each write."""
    gui,ext=expected
    unchanged_check()
    require(live() and studio.health()==expected and review.ARCHIVE.read_bytes()==raw,"changed_before_write")
    mark()
    os.kill(gui,signal.SIGTERM)
    try:
        for _ in range(40):
            try:
                os.kill(gui,0)
            except ProcessLookupError:
                break
            time.sleep(.1)
        else:
            raise Problem("app_did_not_quit")
        studio.guard()
        require(studio.process(True)==ext and live(),"changed_before_write")
        unchanged_check()
        require(live(),"changed_before_write")
        last=raw
        for s,check in zip(steps,checks,strict=True):
            require(review.ARCHIVE.read_bytes()==last and not os.path.lexists(str(review.ARCHIVE)+".tmp-lulu_rules"),
                    "concurrent_edit")
            out,_=studio.run("/usr/bin/sudo","-n",*studio.writer(),*s)
            last=review.ARCHIVE.read_bytes()
            require(("OK:" if s[0]=="add" else "disabled uuid=") in out and
                    normalized(last,start)==check,"write_unconfirmed")
        verify(raw,last)
        unchanged_check()
        require(studio.process(True)==ext and review.ARCHIVE.read_bytes()==last,"unstable")
        since=time.time()
        out,_=studio.run("/usr/bin/sudo","-n",*studio.writer(),"reload","--force",timeout=26)
        require("respawned" in out and "WARNING" not in out,"restart_unconfirmed")
    finally:
        studio.run("/usr/bin/open","-g",str(studio.APP))
    for _ in range(18):
        time.sleep(.5)
        try:
            new_gui,new_ext=studio.health()
            if new_gui!=gui and new_ext[0]!=ext[0]:
                break
        except Problem:
            pass
    else:
        raise Problem("restart_pending")
    started=filter_started(new_ext,since)
    require(studio.health()==(new_gui,new_ext) and review.ARCHIVE.read_bytes()==last,"readback_failed")
    unchanged_check()
    return last,started


def free(db,now):
    return (not recovery.restart_wait(db,now) and not recovery.other_restart(db,"",now)
        and not db.execute("""SELECT 1 FROM repairs WHERE created>? OR state IN ('failed','blocked_again')""",
                           (now-recovery.COOLDOWN,)).fetchone()
        and not db.execute("SELECT 1 FROM owner_requests WHERE state='requested'").fetchone())


def transition(db,ref,status,repair):
    db.execute("UPDATE brew_history SET state=? WHERE ref=?",(status,ref))
    db.execute("UPDATE repairs SET state=? WHERE ref=?",(repair,ref))


def execute(db,cfg,moves):
    now=time.time()
    names=sorted(m.name for m in moves)
    ref=digest("brew:"+json.dumps(sorted((m.name,m.keg.name) for m in moves)))
    config=recovery.verified_config()
    armed=recovery.active(db)
    expected=studio.health()
    with spool.transaction(db):
        if (not armed or not free(db,now) or brew.state(db)!=cfg
                or db.execute("SELECT 1 FROM repairs WHERE ref=?",(ref,)).fetchone()):
            return
        db.execute("INSERT INTO repairs VALUES(?,?,?,'announcing','pending')",(ref,ref,now))
        db.execute("INSERT INTO brew_history VALUES(?,?,?,'announcing',0,0)",(ref,now,",".join(sorted(f"{m.name}={m.keg.name}" for m in moves))))
    def live():
        return (brew.state(db)==cfg and recovery.active(db)==armed and triage.settings()==config
                and 0<=time.time()-now<180)
    def mark():
        # Retain a single pre-batch snapshot even when writer backup timestamps coincide.
        backup=triage.STATE/("brew-before-"+ref+".plist")
        with backup.open("xb") as f:
            os.fchmod(f.fileno(),0o600)
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        with spool.transaction(db):
            require(live(),"cancelled")
            transition(db,ref,"applying","applying")
    result="notice_failed"
    try:
        text="Homebrew 업데이트 "+", ".join(names)+f" · 기존 허용과 차단 예외를 새 버전으로 옮기기 위해 {recovery.GRACE}초 후 LuLu를 한 번 재시작합니다. 필터링이 잠시 중단될 수 있습니다. 취소는 `luluctl brew off`"
        warning=f"brew {len(names)}종 권한 이전 · {recovery.GRACE}초 후 LuLu 재시작 1회, 필터 일시 중단 가능"
        if (live() and triage.send(config["dm"],text)=="sent"
                and desktop.submit(digest("warn"+ref),warning)=="native"):
            result="cancelled"
            time.sleep(recovery.GRACE)
            require(live(),"cancelled")
            # A first passive deny may have arrived during the warning.
            raw=review.ARCHIVE.read_bytes()
            history=history_scope.read()
            updated,_=brew.review_changes(cfg,names,raw,history)
            require({m.name:m.hashes for m in updated}=={m.name:m.hashes for m in moves},"changed")
            after,started=apply(raw,updated,expected,live,mark)
            with spool.transaction(db):
                brew.publish(db,updated,after,cfg,history)
                db.execute("UPDATE restart_guard SET resume=? WHERE id=1",(time.time()+recovery.RESTART_GAP,))
                count=sum(len(m.steps) for m in updated)
                added=sum(s[0]=="add" for m in updated for s in m.steps)
                db.execute("UPDATE brew_history SET added=?,retired=? WHERE ref=?",(added,count-added,ref))
                outcome="migrated" if started else "filter_unconfirmed"
                transition(db,ref,outcome,"readback_only")
            result=outcome
    except Exception:
        if db.execute("SELECT state FROM repairs WHERE ref=?",(ref,)).fetchone()[0]=="applying":
            result="failed"
    if result not in ("migrated","filter_unconfirmed"):
        with spool.transaction(db):
            transition(db,ref,result,result)
    msg={"migrated":"기존 범위 이전 및 필터 시작 확인. 실제 연결은 미확인",
         "filter_unconfirmed":"규칙 이전 확인. 필터 시작 기록 미확인, LuLu 상태 확인 필요",
         "failed":"적용 결과 불명확. 자동 변경 중단, 규칙과 필터 확인 필요",
         "cancelled":"취소 또는 조건 변경으로 이전 중단","notice_failed":"예고 미확인으로 이전 중단"}[result]
    receipt="unconfirmed"
    try:
        if result!="notice_failed" and triage.settings()==config:
            receipt=triage.send(config["dm"],"Homebrew · "+msg)
    except Exception:
        pass
    db.execute("UPDATE repairs SET receipt=? WHERE ref=?",(receipt,ref))
    if receipt!="sent":
        desktop.submit(digest("done"+ref),"#brew · "+msg)


def tick(db,cache):
    now=time.time()
    cfg=brew.state(db)
    if not cfg["enabled"] or not recovery.active(db):
        cache.clear()
        return
    changes=brew.detect(cfg)
    if changes!=cache.get("changes"):
        cache.update(changes=changes,wait=now+8,tries=0)
        db.execute("UPDATE brew_settings SET checked=?,report=?",(now,json.dumps({n:"settling" for n in changes})))
    if not changes or now<cache["wait"] or cache["tries"]>=3:
        return
    if not free(db,now):
        cache["wait"]=now+10
        db.execute("UPDATE brew_settings SET checked=?,report=?",(now,json.dumps({n:"restart_guard" for n in changes})))
        return
    tried={v for row in db.execute("SELECT packages FROM brew_history") for v in row[0].split(",")}
    pending=[n for n,v in changes.items() if f"{n}={v}" not in tried]
    cache["wait"]=now+(20,90,300)[cache["tries"]]
    cache["tries"]+=1
    report={n:"previous_attempt" for n in changes if n not in pending}
    if pending:
        try:
            moves,details=brew.review_changes(cfg,pending,review.ARCHIVE.read_bytes(),history_scope.read())
            report.update(details)
            if moves:
                execute(db,cfg,moves)
        except Exception:
            report.update({n:"verification_error" for n in pending})
    db.execute("UPDATE brew_settings SET checked=?,report=?",(time.time(),json.dumps(report)))


def worker():
    with spool.connect(triage.STATE,"desktop") as db:
        cache={}
        while True:
            try:
                tick(db,cache)
            except Exception:
                emit(error=True,issue="brew_check_failed")
            time.sleep(4)


def start(db):
    recovery.installed()
    import buttons
    db.execute(buttons.SCHEMA)
    db.executescript(brew.TABLES)
    thread=threading.Thread(target=worker,daemon=True)
    thread.start()
    return thread
