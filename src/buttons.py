"""Owner-only decisions. Only the installed coordinator applies a verified request."""
from contextlib import contextmanager
import fcntl
import os
import json
from pathlib import Path
import re
import secrets
import sys
import time
import discovery

from common import Problem, digest, emit
import notice
import routing
import spool
import triage

SCHEMA = """CREATE TABLE IF NOT EXISTS buttons (
 key TEXT PRIMARY KEY, incident TEXT, owner TEXT, ts TEXT, expires REAL,
 decision TEXT, updated INTEGER DEFAULT 0)"""
OPTIONS = {"luluctl_allow_v4":"allow","luluctl_keep_v2":"keep","luluctl_investigate_v2":"investigate",
           "luluctl_mac_v3":"mac","luluctl_dismiss_v3":"dismiss","luluctl_restore_v3":"restore"}


def block_text(text):
    return dict(type="section",text=dict(type="mrkdwn", text=text, verbatim=True))


def card(row, info, key, test=False, report=None, offer=None):
    short = row["id"][:8]
    grant = offer and len(offer)==5
    heading = "알림 테스트 · 가상 사건" if test else info["app"] + (
        " · 새 연결 허용 여부" if grant else " · 기존 허용 복구 가능" if offer else " · 연결 차단 중")
    endpoint=offer[2] if offer and len(offer)>=3 else None
    if isinstance(report,dict):
        context=report.get("context")
        if discovery.valid(context):
            info=dict(info,context=context,adhoc=info.get("adhoc") or context["signature"]=="adhoc")
        report=report.get("text")
    if not isinstance(report,str) or not re.fullmatch(r"[가-힣0-9 .,!?()·]{10,260}",report):
        report=None
    lines=notice.render(row,info,endpoint=endpoint,analysis=report,restoring=bool(offer and not grant))
    if test:
        lines=["가상 사건입니다. 실제 앱과 방화벽에는 영향이 없습니다.",*lines]
    def button(action,title):
        return dict(type="button",text=dict(type="plain_text",text=title),
                    action_id="luluctl_"+action+("_v4" if action=="allow" else "_v2" if action in ("keep","investigate") else "_v3"),value=key)
    if offer and not report and row["done"]==0:
        lines.append("로컬 검토 중 · 기다리지 않고 선택할 수 있습니다.")
    if not test and not offer and info.get("locked"):
        lines.append("*허용 일시 중지* · 이전 규칙 적용 결과를 확인해야 합니다. 앱을 다시 실행해도 잠금은 풀리지 않습니다.")
    controls=[button("keep","계속 차단 · 다시 묻지 않기")]
    if grant:
        _,until,endpoint,app,identifier=offer
        deadline=time.strftime("%H:%M:%S",time.localtime(until))
        import permits
        action,detail=permits.grant_text(endpoint)
        lines.extend([f"서명 확인 · `{identifier}`",detail,
                      f"*새 허용* · {deadline}까지 누르면 이 앱의 위 주소와 포트에 계속 적용됩니다.",
                      "누르면 LuLu가 한 번 재시작되며 잠시 필터링이 중단될 수 있습니다."])
        controls.insert(0,button("allow",action))
    elif offer:
        deadline=time.strftime("%H:%M:%S",time.localtime(offer[1]))
        lines.append(f"이전 승인 범위에 포함된 연결입니다. {deadline}까지 누르면 새 자동 차단 한 건만 비활성화하고 LuLu를 한 번 재시작합니다. 잠시 필터링이 중단될 수 있습니다.")
        controls.insert(0,button("restore","기존 허용 복구"))
    elif not test and not info.get("locked"):
        if info.get("adhoc") or (info.get("context") or {}).get("signature")=="adhoc":
            lines.append("배포자를 확인할 수 없어 Slack에서 허용할 수 없습니다. 응답할 필요는 없습니다.")
        elif row.get("target")=="other" and info["targets"] and info["targets"][0][0].startswith("공인 IP"):
            lines.append("첫 IP와 일치하는 허용 대상을 확인하지 못했습니다. 작업이 멈췄다면 한 번 더 시도하세요. 조건이 맞으면 이 메시지에 허용 버튼이 생깁니다.")
        elif info.get("verified"):
            lines.append("직접 설정한 차단입니다. 기존 규칙은 Slack에서 변경할 수 없습니다.")
        else:
            lines.append("허용할 앱과 주소를 함께 확인하지 못했습니다. 응답하지 않아도 규칙은 그대로입니다.")
    controls.append(button("dismiss","이번만 닫기"))
    blocks = [dict(type="header",text=dict(type="plain_text",text=heading)),
              block_text("\n".join(lines)),dict(type="actions",elements=controls)]
    help_text = ("가상 사건 · 실제 설정 변경 없음" if test else
                 f"계속 차단은 첫 연결만 기억합니다. 이번만 닫기는 설정을 바꾸지 않습니다. · #{short}")
    blocks.append(dict(type="context",elements=[dict(type="mrkdwn",text=help_text,verbatim=True)]))
    return dict(text=heading+"\n"+"\n".join(lines)+"\n"+help_text,blocks=blocks)


def client(dm):
    from slack_sdk import WebClient
    token=os.environ.get("LULUCTL_SLACK_BOT_TOKEN")
    if not token or not dm or dm!=triage.settings()["dm"]:
        raise Problem("slack_unconfigured")
    api = WebClient(token=token,timeout=6,retry_handlers=[])
    conversation = api.conversations_info(channel=dm)["channel"]
    owner = conversation.get("user")
    if (not conversation.get("is_im") or conversation.get("id")!=dm or not owner
            or owner != os.environ.get("LULUCTL_SLACK_OWNER")):
        raise Problem("not_owner_dm")
    return api,owner


def sample():
    return (dict(id="a"*32,first=time.time(),last=time.time(),total=3,done=1,
                 category="application",target="unverified",allows=1,blocks=1),
            dict(app="예시 앱",targets=[("가상 서비스 · `example.org:443`",3)],
                 matched="가상 차단",verified=True,coverage=3))


@contextmanager
def message_lock():
    # Only serialize a late analysis edit against the click claim. Never hold
    # a database transaction over Slack I/O or block the event reader.
    fd=os.open(triage.STATE,os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def preview(db,cfg,row):
    import events
    import recovery
    locked = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='repairs'").fetchone() and db.execute(
        "SELECT 1 FROM repairs WHERE state='failed'").fetchone()
    try:
        raw=events.snapshot(min(120,max(5,int(time.time()-row["first"])+5)))
    except (OSError,Problem):
        # No verifiable evidence means no permission control.
        return dict(notice.describe(row,snapshot=b""),locked=bool(locked)),None
    info=notice.describe(row,snapshot=raw,discover="metadata" if cfg.get("decision") else False)
    if locked:
        return dict(info,locked=True),None
    offer=None
    if row["target"]=="other":
        if info.get("coverage") and info["targets"] and any(
                f"`{domain}:" in info["targets"][0][0] for domain in (*notice.SERVICES,*notice.PUBLIC)):
            offer=recovery.owner_offer(db,row,cfg,info["targets"][0][0],snapshot=raw)
        if not offer:
            offer=recovery.owner_offer(db,row,cfg,grant=True,snapshot=raw)
            if offer:
                info=dict(info,app=offer[3])
    return info,offer


def post(db,cfg,ident,api,owner,report=None,*,key=None):
    test = ident == "test"
    if test:
        row,info = sample()
    else:
        row = routing.lookup(db,ident)
        if (row["state"]!="sending" or row["id"]!=ident or
                db.execute("SELECT policy FROM reviews WHERE id=?",(ident,)).fetchone()[0]
                != triage.fingerprint(cfg)):
            raise Problem("not_pending")
        info,offer=preview(db,cfg,row)
        if cfg.get("decision"):
            report=None
        if not offer and routing.quiet_confirmed(db,row,info):
            return "quiet"
    dm=cfg["dm"]
    if test:
        offer=None
    if time.time()-row["first"]>=120 or triage.settings()!=cfg:
        raise Problem("stale_or_changed")
    key = key or secrets.token_hex(16)
    if not re.fullmatch("[0-9a-f]{32}",key):
        raise Problem("invalid_key")
    if not test and not offer and cfg.get("decision") and not info.get("locked"):
        import job_cards
        if job_cards.merge(db,cfg,row,info,key,api,owner):
            return
    result = api.chat_postMessage(channel=dm,unfurl_links=False,unfurl_media=False,
                                  **card(row,info,key,test,report,offer))
    if not (result.get("ok") and result.get("channel")==dm and
            re.fullmatch("[0-9]+[.][0-9]+",result.get("ts",""))):
        raise Problem("unconfirmed")
    with spool.transaction(db):
        if offer:
            db.execute("INSERT INTO owner_requests VALUES(?,?,?,?)",
                       (ident,offer[0],offer[1],"allow_offered" if len(offer)==5 else "restore_offered"))
        db.execute("DELETE FROM buttons WHERE expires<?",(time.time()-86400,))
        db.execute("INSERT INTO buttons VALUES(?,?,?,?,?,NULL,0)",
                   (digest(key),ident,digest(dm+":"+owner),result["ts"],row["first"]+86400))
        # A fast click must not expire while the SDK process is shutting down.
        if not test and db.execute("""UPDATE routing SET state='question',changed=?
                 WHERE id=? AND state='sending'""",(time.time(),ident)).rowcount:
            db.execute("UPDATE reviews SET dm='sent' WHERE id=?",(ident,))
            db.execute("UPDATE incidents SET status='dm' WHERE id=?",(ident,))


def analysis_facts(row,info):
    service = "unconfirmed"
    services=info.get("services",[])
    if info.get("role")=="mcp_tunnel" and services==["api.openai.com"]:
        service="tunnel"
    elif len(services)==1 and services[0] in ("api.openai.com","chatgpt.com"):
        service="ai_service"
    elif len(services)==1 and services[0] in ("github.com","api.github.com","raw.githubusercontent.com"):
        service="repository"
    elif len(services)==1 and services[0] in ("clientsettingscdn.roblox.com","bag.itunes.apple.com"):
        service="settings"
    elif len(services)==1 and services[0]=="sentry-relay.rbxinfra.com":
        service="logging"
    elif info["targets"] and len(services)<=1:
        target = next((t for t,_ in info["targets"] if services and f"`{services[0]}:" in t),
                      info["targets"][0][0])
        if target.startswith(("Firebase 로그","Sentry 오류","앱 사용 통계")):
            service = "logging"
        elif target.startswith(("Crashlytics 오류","Firebase 원격")):
            service = "settings"
        elif target.startswith(("GitHub","npm ","Python 패키지")):
            service = "development"
    if row.get("allows") is None:
        return None
    facts = ("diagnosis "+triage.facts(row)+f" attempts={row['total']} service={service} "
             + ("rule=confirmed" if info["verified"] else "rule=uncertain"))
    context=discovery.codes(info.get("context"))
    return facts+" "+context if context else facts


def valid_diagnosis(facts):
    from discovery import FIELDS
    base=(r"diagnosis class=(system|application|runtime|other) target=(unverified|other) "
          r"allows=\d{1,6} blocks=\d{1,6} attempts=\d{1,8} "
          r"service=(logging|settings|development|repository|tunnel|ai_service|unconfirmed) rule=(confirmed|uncertain)")
    extra="".join(f" {name}=("+"|".join(map(re.escape,values))+")" for name,values in FIELDS.items())
    return bool(re.fullmatch(base+"(?:"+extra+")?",facts))


def analyze(row,info):
    if row.get("apple") in ("keep","verify","narrow"):
        return triage.summary(row)
    return None


def show_on_mac(row):
    import subprocess
    import selectors
    info=notice.describe(row,local=True)
    lines=[f"{info['app']} · {row['total']}회 차단",info["matched"]]
    lines.extend(f"{target.replace(chr(96),'')} · {count}회" for target,count in info["targets"][:4])
    if not info["targets"]:
        lines.append("최근 기록에서 목적지를 다시 확인할 수 없습니다. 해당 기능을 다시 사용해 보세요.")
    lines.extend(["","LuLu 메뉴에서 Rules를 열고 이 앱을 검색하세요.",
                  "앱과 대상 주소, 포트가 일치하는 규칙을 확인하세요. 전체 앱 허용은 필요하지 않습니다.",
                  "방화벽 설정은 변경하지 않았습니다."])
    import installation
    binary=installation.bundle()/"Contents/MacOS/luluctl"
    with selectors.DefaultSelector() as sel:
        proc=subprocess.Popen([str(binary),"_inspect"],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL,text=True,start_new_session=True)
        proc.stdin.write("⏎".join(lines)+"\n")
        proc.stdin.close()
        sel.register(proc.stdout,selectors.EVENT_READ)
        return bool(sel.select(5)) and proc.stdout.readline().strip()=="presented"


def request_restore(db,ident,now):
    if not db.execute("""UPDATE owner_requests SET state='requested' WHERE incident=?
                     AND state='offered' AND deadline>?""",(ident,now)).rowcount:
        return False
    db.execute("UPDATE routing SET state='requested',changed=? WHERE id=?",(now,ident))
    return True


def start_allow(db,cfg,row,api,ts,grant=True):
    """Publish a warning on the same DM before enabling the supervisor to reserve."""
    import recovery
    ident=row["id"]
    plan=recovery.owner_offer(db,row,cfg,grant=grant,return_plan=True)
    expected="allow_offered" if grant else "restore_offered"
    if not plan or not db.execute("""SELECT 1 FROM owner_requests WHERE incident=?
            AND state=? AND proof=? AND deadline>?""",
            (ident,expected,recovery.proof(plan),time.time())).fetchone():
        return None
    ev=plan.evidence
    app=notice.app_title(ev.path,False) or plan.key.split(":",1)[0]
    title=f"{app} → `{ev.host}:{ev.port}` · #{ident[:8]}"
    reason="새 허용 규칙 적용" if grant else "기존 허용 복구"
    warning=(f"*{title}*\n{reason}을 위해 최종 확인 후 지금 LuLu 앱과 필터를 한 번 재시작합니다. "
             "잠시 필터링이 중단될 수 있습니다.")
    receipt=api.chat_update(channel=cfg["dm"],ts=ts,text=warning,blocks=[block_text(warning)])
    if not receipt.get("ok") or receipt.get("ts")!=ts or receipt.get("channel")!=cfg["dm"]:
        return None
    with spool.transaction(db):
        now=time.time()
        if not db.execute("""UPDATE owner_requests SET state='requested' WHERE incident=?
                  AND state=? AND proof=? AND deadline>? AND EXISTS
                  (SELECT 1 FROM routing WHERE id=? AND state='question' AND answer_deadline>?)""",
                  (ident,expected,recovery.proof(plan),now,ident,now)).rowcount:
            return None
        db.execute("UPDATE routing SET state='requested',changed=? WHERE id=?",(now,ident))
    return title


def restore_result(db,ident,ready=None):
    import recovery
    for _ in range(100):
        row=db.execute("SELECT state FROM repairs WHERE incident=?",(ident,)).fetchone()
        if row and row[0]=="observing" and ready:
            ready()
            ready=None
        if row and row[0] in recovery.RESULTS:
            return recovery.RESULTS[row[0]],True
        request=db.execute("SELECT state,deadline FROM owner_requests WHERE incident=?",(ident,)).fetchone()
        if not row and (not request or request[0]=="closed" or time.time()>request[1]):
            break
        time.sleep(1)
    with spool.transaction(db):
        if db.execute("SELECT 1 FROM repairs WHERE incident=?",(ident,)).fetchone():
            return "아직 적용 결과를 확인하지 못했습니다. 같은 요청은 반복하지 않습니다.",True
        db.execute("UPDATE owner_requests SET state='closed' WHERE incident=?",(ident,))
        db.execute("UPDATE routing SET state='question' WHERE id=? AND state='requested'",(ident,))
    return "시간이 지났거나 규칙 또는 적용 조건이 달라져 변경하지 않았습니다.",False


def respond(db,cfg,item,api,owner):
    import recovery
    if not (item["dm"]==cfg["dm"] and item["user"]==owner and item["action"] in OPTIONS
            and re.fullmatch("[a-f0-9]{32}",item["key"])):
        raise Problem("unrecognized_button")
    answer=OPTIONS[item["action"]]
    key=digest(item["key"])
    with message_lock(), spool.transaction(db):
        record=db.execute("SELECT * FROM buttons WHERE key=?",(key,)).fetchone()
        if not record or record["owner"]!=digest(cfg["dm"]+":"+owner) or record["ts"]!=item["ts"]:
            raise Problem("wrong_message")
        if record["updated"] or record["decision"]:
            return
        ident=record["incident"]
        test=ident=="test"
        if record["expires"]<=time.time():
            answer="expired"
        elif not test:
            row=routing.lookup(db,ident)
            if row["state"]=="question" and row["answer_deadline"]>time.time():
                if answer in ("allow","restore"):
                    now=time.time()
                    request=db.execute("""SELECT state FROM owner_requests WHERE incident=?
                                          AND deadline>?""",(ident,now)).fetchone()
                    permitted=("allow_offered",) if answer=="allow" else ("restore_offered","offered")
                    if not request or request["state"] not in permitted:
                        answer="unavailable"
                    elif recovery.other_restart(db,ident,now):
                        answer="busy"
                    elif recovery.restart_wait(db,now):
                        answer="cooling"
                    elif request["state"]=="restore_offered":
                        answer="restore_now"
                    elif answer=="restore" and not request_restore(db,ident,now):
                        answer="unavailable"
                elif answer in ("keep","dismiss"):
                    routing.record_answer(db,row,answer)
            elif row["state"] in ("keep","dismiss"):
                answer=row["state"]
            else:
                answer="expired"
        db.execute("UPDATE buttons SET decision=? WHERE key=?",(answer,key))
    if not test and answer in ("keep","dismiss","expired"):
        import job_cards
        if job_cards.answered(db,cfg,api,record):
            return
    if answer=="cooling":
        wait=recovery.restart_wait(db,time.time())
        info,offer=preview(db,cfg,row)
        if offer and db.execute("""SELECT 1 FROM owner_requests WHERE incident=? AND proof=?
             AND state IN ('allow_offered','restore_offered') AND deadline>?""",
             (ident,offer[0],time.time()+wait)).fetchone():
            until=time.strftime("%H:%M:%S",time.localtime(time.time()+wait+1))
            message=card(row,info,item["key"],offer=offer)
            note=f"연속 재시작을 막기 위해 이번 요청을 적용하지 않았습니다. {until} 이후에 다시 눌러주세요."
            message["text"]=note+"\n"+message["text"]
            section=message["blocks"][1]["text"]
            section["text"]=note+"\n"+section["text"]
            with message_lock():
                try:
                    receipt=api.chat_update(channel=cfg["dm"],ts=record["ts"],**message)
                    if not receipt.get("ok") or receipt.get("ts")!=record["ts"] or receipt.get("channel")!=cfg["dm"]:
                        raise Problem("restart_wait_update_unconfirmed")
                finally:
                    db.execute("UPDATE buttons SET decision=NULL WHERE key=? AND decision='cooling'",(key,))
            return
        answer="busy"
    if answer=="busy":
        with spool.transaction(db):
            db.execute("UPDATE owner_requests SET state='closed' WHERE incident=?",(ident,))
            db.execute("UPDATE routing SET state='expired' WHERE id=? AND state='question'",(ident,))
            db.execute("UPDATE buttons SET decision='busy' WHERE key=?",(key,))
    if test:
        row,info=sample()
    else:
        row=routing.lookup(db,ident)
        info=(dict(app="LuLu",targets=[]) if answer in ("allow","restore_now")
              else notice.describe(row,owner_retry=True))
    title="가상 사건" if test else f"{info['app']} · #{ident[:8]}"
    terminal=True
    if answer=="busy":
        text="다른 규칙을 적용 중이거나 필터가 방금 재시작됐습니다. 이 요청은 취소했고 예약된 변경은 없습니다. 1분 뒤 앱에서 같은 작업을 다시 시도하세요."
    elif answer=="expired":
        text="이미 종료된 질문입니다. 변경 사항이 없습니다."
    elif test:
        text="가상 사건으로 응답을 확인했습니다. 실제 설정은 바뀌지 않았습니다."
    elif answer=="keep":
        text=f"차단 유지 결정을 기억했습니다. 같은 연결은 다시 묻지 않습니다.\n다시 알림 받기 · Mac에서 `luluctl review forget {ident[:8]}`"
    elif answer=="dismiss":
        text="이번 알림을 닫았습니다. 새 사건은 다시 검토합니다. 규칙은 그대로입니다."
    elif answer in ("allow","restore_now"):
        try:
            approved=start_allow(db,cfg,row,api,record["ts"],answer=="allow")
        except Exception:
            approved=None
        if approved:
            title=approved
            def ready():
                body=f"*{title}*\n규칙 적용과 필터 재시작을 확인했습니다. 지금 앱에서 다시 시도하세요."
                try:
                    api.chat_update(channel=cfg["dm"],ts=record["ts"],text=body,blocks=[block_text(body)])
                except Exception:
                    pass  # The final receipt is independent.
            text,terminal=restore_result(db,ident,ready)
            if terminal and answer=="allow" and db.execute("""SELECT 1 FROM repairs WHERE incident=?
                    AND state IN ('readback_only','allowed_observed')""",(ident,)).fetchone():
                text="이 연결의 허용 규칙을 추가했습니다. "+text+" 앱에서 다시 시도하세요."
        else:
            text="승인 기한, 현재 규칙 또는 사전 안내를 확인하지 못해 허용하지 않았습니다."
            terminal=False
    elif answer=="restore":
        text,terminal=restore_result(db,ident)
    elif answer=="unavailable":
        text="승인 기한이 지났거나 이 메시지에서 허용할 수 없는 연결입니다. 규칙은 그대로입니다."
        terminal=False
    elif answer=="mac":
        terminal=False
        try:
            visible=show_on_mac(row)
        except OSError:
            visible=False
        text=("Mac에 규칙 확인 창을 표시했습니다. 설정은 그대로입니다." if visible else
              f"Mac에 창을 표시하지 못했습니다. Mac에서 `luluctl review show {ident[:8]} --names`로 확인하세요.")
    else:
        # A prior version's analysis button must leave the choice open.
        terminal=False
        text=analyze(row,info) or "분석을 완료하지 못했습니다. 현재 차단은 유지됩니다."
    if not terminal and not test and answer in ("allow","restore_now"):
        info=notice.describe(row)
    body=f"*{title}*\n{text}"
    if terminal:
        blocks=[block_text(body)]
        if info["targets"] and answer!="allow":
            blocks.append(block_text("\n".join(f"• {target} · {count}회" for target,count in info["targets"][:5])))
    else:
        blocks=card(row,info,item["key"])["blocks"]
        blocks[1]=block_text(text+"\n"+blocks[1]["text"]["text"])
        db.execute("UPDATE buttons SET decision=NULL WHERE key=?",(key,))
    try:
        result=api.chat_update(channel=cfg["dm"],ts=record["ts"],text=body,blocks=blocks)
    except Exception:
        result={}
    if terminal and answer in ("allow","restore_now") and not test:
        if (result.get("ok") and result.get("ts")==record["ts"] and result.get("channel")==cfg["dm"]):
            db.execute("UPDATE repairs SET receipt='sent' WHERE incident=?",(ident,))
        else:
            import desktop
            desktop.submit(digest("result"+ident), ("#"+ident[:8]+" "+text)[:64])
    if terminal and result.get("ok"):
        db.execute("UPDATE buttons SET updated=1 WHERE key=?",(key,))


def handle(mode):
    cfg=triage.settings()
    if not cfg.get("owner_details"):
        raise Problem("owner_details_disabled")
    data=json.loads(sys.stdin.read(2048))
    if mode=="_button" and data.get("dm")!=cfg["dm"]:
        raise Problem("not_owner_channel")
    api,owner=client(cfg["dm"])
    with spool.connect(triage.STATE,"desktop") as db:
        db.execute(SCHEMA)
        if mode=="_button":
            respond(db,cfg,data,api,owner)
        elif mode=="_recheck":
            recheck(db,cfg,data["id"],api,owner)
            print("handled")
        elif mode=="_refresh":
            refresh(db,cfg,data,api,owner)
            print("handled")
        else:
            result=post(db,cfg,data["id"],api,owner,data.get("report"),key=data.get("key"))
            print(result or "submitted")


# Match an asynchronous review to its still-open card. The random button
# value stays in RAM and crosses only the private stdin pipe to the SDK.
_pending={}


def invoke(mode,ident,report,key):
    python=sys.executable
    return triage.run([python,"-I","-B",Path(sys.argv[0]).absolute(),mode],
                      json.dumps(dict(id=ident,report=report,key=key),ensure_ascii=False),24)


def send(ident,report=None):
    key=secrets.token_hex(16)
    result=invoke("_blocks",ident,report,key)
    if result=="quiet":
        return "quiet"
    if result!="submitted":
        return "unconfirmed"
    if ident!="test" and not report and not triage.settings().get("decision"):
        _pending[ident]=(key,time.monotonic()+120)
    return "sent"


def refresh_ready(db):
    for ident,(key,until) in list(_pending.items()):
        item=db.execute("""SELECT q.state,r.done FROM routing q JOIN reviews r USING(id)
                           WHERE q.id=?""",(ident,)).fetchone()
        if item and item["state"] in ("question","sending") and time.monotonic()<until:
            if item["state"]=="sending" or not item["done"]:
                continue
            if invoke("_refresh",ident,triage._explanations.pop(ident,None),key)!="handled":
                emit(error=True,issue="analysis_update_skipped")
        _pending.pop(ident,None)
        triage._explanations.pop(ident,None)


def refresh(db,cfg,data,api,owner):
    ident,key=data["id"],data["key"]
    row=routing.lookup(db,ident)
    if row["state"]!="question" or time.time()-row["first"]>=120:
        return
    info,offer=preview(db,cfg,row)
    with message_lock():
        if db.execute("""SELECT 1 FROM buttons b JOIN buttons peer ON b.ts=peer.ts AND b.owner=peer.owner
                      WHERE b.incident=? AND b.incident!=peer.incident""",(ident,)).fetchone():
            return
        current=db.execute("""SELECT b.ts,o.proof,o.deadline FROM buttons b
             JOIN routing q ON q.id=b.incident JOIN reviews r ON r.id=b.incident
             LEFT JOIN owner_requests o ON o.incident=b.incident
             WHERE b.key=? AND b.incident=? AND b.owner=? AND b.decision IS NULL AND b.updated=0
             AND q.state='question' AND r.dm='sent' AND r.policy=? AND b.expires>?""",
             (digest(key),ident,digest(cfg["dm"]+":"+owner),triage.fingerprint(cfg),time.time())).fetchone()
        if not current or triage.settings()!=cfg:
            return
        if current["proof"]:
            if not offer or current["proof"]!=offer[0] or current["deadline"]<=time.time():
                return
        else:
            offer=None
        response=api.chat_update(channel=cfg["dm"],ts=current["ts"],
                                 **card(row,info,key,report=data.get("report"),offer=offer))
        if (not response.get("ok") or response.get("ts")!=current["ts"]
                or response.get("channel")!=cfg["dm"]):
            raise Problem("analysis_update_unconfirmed")


def recheck(db,cfg,ident,api,owner):
    """Upgrade only a previously delivered question when a retry proves the original peer."""
    import events
    import recovery
    def pending():
        return db.execute("""SELECT b.ts,b.key FROM buttons b JOIN routing q ON q.id=b.incident
            JOIN reviews r ON r.id=q.id LEFT JOIN owner_requests o ON o.incident=q.id
            WHERE q.id=? AND q.state='question' AND q.answer_deadline>? AND r.dm='sent'
            AND r.policy=? AND b.owner=? AND b.decision IS NULL AND b.updated=0
            AND b.expires>? AND o.incident IS NULL
            AND NOT EXISTS (SELECT 1 FROM buttons peer WHERE peer.ts=b.ts AND peer.owner=b.owner AND peer.incident!=b.incident)""",
            (ident,time.time(),triage.fingerprint(cfg),digest(cfg["dm"]+":"+owner),time.time())).fetchone()
    row=routing.lookup(db,ident)
    age=time.time()-row["first"]
    if (row["id"]!=ident or row["target"]!="other" or row["total"]<2
            or not 0<=age<recovery.OWNER_WINDOW or not pending()):
        return
    raw=events.snapshot(min(recovery.OWNER_WINDOW,int(age)+6))
    offer=recovery.owner_offer(db,row,cfg,grant=True,snapshot=raw)
    if not offer:
        return
    info=notice.describe(row,snapshot=raw,owner_retry=True)
    if not info.get("coverage"):
        return
    info["app"]=offer[3]
    # A fresh action token prevents a cached button on the pre-offer card
    # from being interpreted as approval. Never persist its plaintext.
    key=secrets.token_hex(16)
    with message_lock():
        current=pending()
        if not current or cfg!=triage.settings() or offer[1]<=time.time():
            return
        msg=card(dict(row,done=1 if cfg.get("decision") else 0),info,key,offer=offer)
        response=api.chat_update(channel=cfg["dm"],ts=current["ts"],**msg)
        if (not response.get("ok") or response.get("channel")!=cfg["dm"]
                or response.get("ts")!=current["ts"]):
            raise Problem("offer_update_unconfirmed")
        with spool.transaction(db):
            if not pending() or cfg!=triage.settings() or offer[1]<=time.time():
                raise Problem("offer_expired")
            db.execute("UPDATE buttons SET key=? WHERE key=?",(digest(key),current["key"]))
            db.execute("INSERT INTO owner_requests VALUES(?,?,?,'allow_offered')",
                       (ident,offer[0],offer[1]))
    # The permission is ready. Only a new analysis with the confirmed service
    # may edit this version of the message. Do not hold the click lock here.
    if cfg.get("decision"):
        return
    details=notice.describe(row,snapshot=raw,discover=True,owner_retry=True)
    report=analyze(row,details)
    with message_lock():
        fresh=db.execute("""SELECT b.ts FROM buttons b JOIN routing q ON q.id=b.incident
             JOIN owner_requests o ON o.incident=q.id WHERE q.id=? AND q.state='question'
             AND b.key=? AND b.decision IS NULL AND b.updated=0 AND o.proof=?
             AND o.state='allow_offered' AND o.deadline>?""",
             (ident,digest(key),offer[0],time.time())).fetchone()
        if not fresh or cfg!=triage.settings():
            return
        msg=card(dict(row,done=1 if report else -1),info,key,
                 report=dict(text=report,context=details.get("context")),offer=offer)
        response=api.chat_update(channel=cfg["dm"],ts=fresh["ts"],**msg)
        if (not response.get("ok") or response.get("channel")!=cfg["dm"]
                or response.get("ts")!=fresh["ts"]):
            raise Problem("analysis_update_unconfirmed")


def check_retries(db,started,seen):
    """Check only new evidence for open questions. No old DM replay on startup."""
    import recovery
    now=time.time()
    cfg=triage.settings()
    if not cfg.get("owner_details") or not recovery.active(db):
        return
    for ident,(_,expiry,_) in list(seen.items()):
        if expiry<now:
            seen.pop(ident,None)
    rows=db.execute("""SELECT i.id,i.total,i.first FROM incidents i JOIN routing q USING(id)
            JOIN reviews r USING(id) JOIN buttons b ON b.incident=i.id
            LEFT JOIN owner_requests o ON o.incident=i.id
            WHERE i.first>? AND i.last>=? AND i.total>=2 AND q.state='question'
            AND r.dm='sent' AND r.policy=? AND r.target='other' AND o.incident IS NULL
            AND b.updated=0 AND b.decision IS NULL AND b.expires>? ORDER BY i.last DESC""",
            (now-recovery.OWNER_WINDOW,max(started,now-120),triage.fingerprint(cfg),now)).fetchall()
    for ident,total,first in rows:
        count,_,next_check=seen.get(ident,(0,0,0))
        if count>=total or next_check>now:
            continue
        seen[ident]=(total,first+recovery.OWNER_WINDOW,now+5)
        row=routing.lookup(db,ident)
        if recovery.owner_offer(db,row,cfg,grant=True):
            # The isolated SDK process must validate the same original event itself.
            python=sys.executable
            if triage.run([python,"-I","-B",Path(sys.argv[0]).absolute(),"_recheck"],
                          json.dumps(dict(id=ident)),110)!="handled":
                emit(error=True,issue="offer_recheck_unconfirmed")
            return


def retry_worker():
    import sqlite3
    started=time.time()
    seen={}
    with spool.connect(triage.STATE,"desktop","unified-log") as db:
        db.execute(SCHEMA)
        while True:
            try:
                check_retries(db,started,seen)
            except (sqlite3.Error,Problem,OSError,ValueError):
                emit(error=True,issue="offer_recheck_failed")
            time.sleep(1)
