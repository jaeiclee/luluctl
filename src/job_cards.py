"""Combine non-grant Slack notices. Each operation retains its own decision key."""
import secrets
import time

from common import Problem,digest
import notice
import routing
import spool

WINDOW=90
LIMIT=8


def group(db,ident):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE name='agent_flows'").fetchone():
        return None
    item=db.execute("""SELECT f.job,i.app,w.id FROM incidents i JOIN routing q USING(id)
        LEFT JOIN agent_flows f USING(id) LEFT JOIN runtime_web w USING(id)
        WHERE i.id=? AND q.lane='other'""",(ident,)).fetchone()
    if not item:
        return None
    return item[0] or (item[1] if item[2] else None)


def members(db,owner,ts):
    return db.execute("""SELECT b.*,i.first,r.policy,o.incident AS offer FROM buttons b
        JOIN incidents i ON i.id=b.incident JOIN reviews r ON i.id=r.id
        LEFT JOIN owner_requests o ON o.incident=b.incident
        WHERE b.owner=? AND b.ts=? ORDER BY i.first""",(owner,ts)).fetchall()


def render(db,rows,extra=None):
    import buttons
    sections=[]
    keys=[]
    summary=[]
    items=[(b["incident"],b["decision"],b["key"]) for b in rows]
    if extra:
        items.append((extra[0],None,None))
    title="실행 환경 · 연결 차단"
    for ident,answer,old in items:
        row=routing.lookup(db,ident)
        info=extra[1] if not old else notice.describe(row,owner_retry=True)
        app=info.get("app")
        if app and app!="실행 환경" and title=="실행 환경 · 연결 차단":
            title=app[:60]+" · 연결 차단"
        task=db.execute("SELECT agent FROM task_links WHERE id=?",(ident,)).fetchone() if db.execute(
            "SELECT 1 FROM sqlite_master WHERE name='task_links'").fetchone() else None
        if task and task[0] in ("codex","com.anthropic.claude-code","com.anthropic.claudefordesktop"):
            title=("Codex" if task[0]=="codex" else "Claude")+" · Python 공개 자료 조회"
        options=[t for t,_ in info.get("targets",[]) if t]
        # Display only the sanitized name derived from this incident's own verdict.
        target=next((t for t in options if "`" in t),options[0] if options else "주소 미확인")
        status={"keep":"차단 유지 · 다시 묻지 않음","dismiss":"이번 알림 닫음"}.get(answer)
        active=not answer and row["state"] in ("sending","question") and row["answer_deadline"]>time.time()
        status=status or ("차단 중" if active else "종료")
        line=f"• {target[:190]} · {status} · #{ident[:8]}"
        summary.append(line)
        sections.append(buttons.block_text(line))
        if active:
            key=secrets.token_hex(16) if old else extra[2]
            if old:
                keys.append((digest(key),old))
            sections.append(dict(type="actions",block_id="site_"+ident[:12]+"_"+secrets.token_hex(4),
                elements=[dict(type="button",action_id=action,value=key,text=dict(type="plain_text",text=label))
                for action,label in (("luluctl_keep_v2","이 연결 계속 차단"),("luluctl_dismiss_v3","이번만 닫기"))]))
    note=("이 작업은 위 사이트에서 자료를 읽지 못했습니다. " if title.endswith("공개 자료 조회")
          else "요청한 작업을 확인하지 못했습니다. ")
    note+="자동 허용하지 않았습니다. 각 선택은 바로 위 연결에만 적용됩니다."
    return dict(text="\n".join([title,*summary,note]),blocks=[
        dict(type="header",text=dict(type="plain_text",text=title)),*sections,buttons.block_text(note)]),keys


def update(db,cfg,api,rows,extra=None):
    import triage
    if triage.settings()!=cfg or any(r["offer"] or r["policy"]!=triage.fingerprint(cfg) for r in rows):
        raise Problem("changed_job")
    msg,keys=render(db,rows,extra)
    ts=rows[0]["ts"]
    result=api.chat_update(channel=cfg["dm"],ts=ts,**msg)
    if not result.get("ok") or result.get("channel")!=cfg["dm"] or result.get("ts")!=ts:
        raise Problem("job_update_unconfirmed")
    with spool.transaction(db):
        for new,old in keys:
            db.execute("UPDATE buttons SET key=? WHERE key=? AND decision IS NULL AND updated=0",(new,old))
        if extra:
            ident,_,key=extra
            first=db.execute("SELECT first FROM incidents WHERE id=?",(ident,)).fetchone()[0]
            db.execute("INSERT INTO buttons VALUES(?,?,?,?,?,NULL,0)",
                       (digest(key),ident,rows[0]["owner"],ts,first+86400))
            db.execute("UPDATE routing SET state='question',changed=? WHERE id=? AND state='sending'",(time.time(),ident))
            db.execute("UPDATE reviews SET dm='sent' WHERE id=?",(ident,))
            db.execute("UPDATE incidents SET status='dm' WHERE id=?",(ident,))


def merge(db,cfg,row,info,key,api,owner):
    import buttons,triage
    job=group(db,row["id"])
    if not job or not cfg.get("decision"):
        return False
    owner_key=digest(cfg["dm"]+":"+owner)
    with buttons.message_lock():
        recent=db.execute("""SELECT b.ts,b.incident FROM buttons b JOIN incidents i ON i.id=b.incident
             JOIN routing q ON q.id=i.id JOIN reviews r ON r.id=i.id
             LEFT JOIN owner_requests o ON o.incident=b.incident
             WHERE b.owner=? AND i.app=? AND i.first BETWEEN ? AND ? AND b.decision IS NULL
             AND b.updated=0 AND o.incident IS NULL AND q.state='question' AND r.dm='sent'
             AND r.policy=? ORDER BY i.first DESC LIMIT 16""",
             (owner_key,row["app"],time.time()-WINDOW,time.time(),triage.fingerprint(cfg))).fetchall()
        for ts,ident in recent:
            if group(db,ident)!=job:
                continue
            rows=members(db,owner_key,ts)
            if not rows or len(rows)>=LIMIT or rows[0]["first"]<time.time()-WINDOW or any(
                    r["offer"] or group(db,r["incident"])!=job or (r["decision"] and not r["updated"]) for r in rows):
                continue
            update(db,cfg,api,rows,(row["id"],info,key))
            return True
    return False


def answered(db,cfg,api,record):
    import buttons
    with buttons.message_lock():
        if not db.execute("SELECT 1 FROM buttons WHERE owner=? AND ts=? AND incident!=?",
                          (record["owner"],record["ts"],record["incident"])).fetchone():
            return False
        rows=members(db,record["owner"],record["ts"])
        if len(rows)<2:
            return False
        update(db,cfg,api,rows)
        db.execute("UPDATE buttons SET updated=1 WHERE key=?",(record["key"],))
        return True
