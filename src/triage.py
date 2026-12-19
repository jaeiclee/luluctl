"""A bounded, independent review queue. Only categorical facts leave the Mac."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
import time

from common import Problem, digest, emit
import spool
import decision
import preferences
import routing

STATE = Path.home() / "Library/Application Support/luluctl"
CONFIG = STATE / "review.json"
DECISIONS = {"keep": "차단 유지", "verify": "원인 확인", "narrow": "제한적 예외 검토",
             "failed": "검토 실패", "off": "꺼짐", "waiting": "대기"}
SCHEMA = """CREATE TABLE IF NOT EXISTS reviews (
 id TEXT PRIMARY KEY, policy TEXT, category TEXT, target TEXT,
 allows INTEGER, blocks INTEGER, apple TEXT, hermes TEXT, dm TEXT,
 attempt INTEGER DEFAULT 0, due REAL DEFAULT 0, done INTEGER DEFAULT 0)"""


def policy(apple, hermes, dm, owner_details=False):
    if type(apple) is not bool or type(hermes) is not bool:
        raise Problem("invalid_policy")
    if dm is not None and (not hermes or not re.fullmatch(r"D[A-Z0-9]{8,16}", dm)):
        raise Problem("need_hermes_and_direct_message_id")
    if type(owner_details) is not bool or (owner_details and not dm):
        raise Problem("need_owner_dm")
    cfg = dict(apple=apple, hermes=hermes, dm=dm)
    if owner_details:
        cfg["owner_details"] = True
    return cfg


def routes():
    if not CONFIG.exists():
        return policy(False, False, None)
    info = CONFIG.lstat()
    if CONFIG.is_symlink() or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise Problem("unsafe_review_settings")
    return policy(**json.loads(CONFIG.read_text()))


def settings():
    cfg=routes()
    try:
        options=preferences.read()
        if options!=preferences.DEFAULTS:
            cfg["policy"]=options
        model=decision.settings()
    except Problem:
        # Fail visibly without falling back to a conversational model.
        model={"host":"invalid"}
    if model:
        cfg["decision"]=model
    return cfg


def configure(cfg):
    STATE.mkdir(mode=0o700, exist_ok=True)
    if STATE.is_symlink() or STATE.stat().st_mode & 0o077 or STATE.stat().st_uid != os.getuid():
        raise Problem("unsafe_review_directory")
    with tempfile.NamedTemporaryFile(dir=STATE, mode="w", delete=False) as f:
        json.dump(cfg, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, CONFIG)


def run(command, data, timeout):
    try:
        with tempfile.TemporaryDirectory() as cwd:
            result = subprocess.run(command, input=data, text=True, capture_output=True,
                                    cwd=cwd, timeout=timeout)
        if result.returncode == 0:
            return result.stdout.strip()
    except (subprocess.TimeoutExpired, OSError, UnicodeError):
        pass
    return ""


def facts(row):
    if (row["category"] not in ("application", "runtime", "system", "other")
            or row["target"] not in ("other", "unverified", "telemetry")
            or not all(type(row[k]) is int and 0 <= row[k] < 1000000 for k in ("allows", "blocks"))):
        raise Problem("invalid_review_data")
    # Older rows also carry a guess, never a verified classification.
    data = dict(row)
    if data["target"] == "telemetry":
        data["target"] = "unverified"
    return "class={category} target={target} allows={allows} blocks={blocks}".format(**data)


_explanations = {}
delivery_ready = threading.Event()
review_ready = threading.Event()
service_ready = threading.Event()


def evaluate(engine, data, incident=None):
    package = Path(sys.argv[0]).absolute()
    if engine == "apple":
        result = run([package.parent.parent / "MacOS/luluctl", "_review"], data, 15)
    else:
        python = Path.home() / ".hermes/hermes-agent/venv/bin/python"
        prompt = "review " + data if incident else data
        result = run([python, "-I", "-B", package, "_hermes", prompt], "", 45)
        lines = result.splitlines()
        result = lines[0].removeprefix("decision=") if result.startswith("decision=") else ""
        if incident and len(lines)==2 and re.fullmatch(r"report=[가-힣0-9 .,!?()·]{10,260}",lines[1]):
            if len(_explanations)>=128:
                _explanations.pop(next(iter(_explanations)),None)
            _explanations[incident]=lines[1][7:]
    return result if result in ("keep", "verify", "narrow") else "failed"


def summary(row):
    if not re.fullmatch("[0-9a-f]{32}", row["id"]):
        raise Problem("invalid_id")
    if "lane" in row.keys() and row["lane"] in ("manual","muted"):
        return "기존 차단 유지" if row["lane"] == "manual" else "사용자 결정에 따라 알림 보류"
    if "outcome" in row.keys() and row["outcome"]:
        return {"service_repeat":"동일한 자동 차단 규칙의 앞선 사건에 포함", "service_pending":"서비스 자동 허용 조건 재확인 중", "service_allowed":"서명과 서비스 확인 후 해당 주소만 자동 허용",
                "service_failed":"적용 결과 불명확 · LuLu 확인 필요","already_allowed":"기존 차단 이후 상시 허용됨", "record":"확인된 진단 서비스만 기록", "notify":"사용자 확인 필요",
                "candidate":"기존 허용 복구 조건 확인", "observe":"단발성 연결 재확인"}.get(row["outcome"], "처리 상태 확인")
    if row["apple"]=="off" and row["hermes"]=="off":
        return "앱 내 분류 결과는 luluctl model status에서 확인할 수 있습니다"
    facts(row)
    verdicts = [row[k] for k in ("apple", "hermes") if row[k] != "off"]
    if row["target"] in ("unverified", "telemetry"):
        reason = "연결 용도를 확인할 수 없어 자동 처리를 보류했습니다"
    elif row["allows"] and row["blocks"]:
        reason = "허용·차단 규칙이 공존합니다. 적용 범위를 먼저 확인하세요"
    elif "failed" in verdicts or not verdicts or len(set(verdicts)) > 1:
        reason = "판단 근거 부족. 차단 유지 후 직접 확인하세요"
    elif verdicts[0] == "narrow":
        reason = "필수 기능 장애가 재현되면 해당 연결만 예외 검토"
    elif verdicts[0] == "keep":
        reason = "필수 연결이라는 근거가 없어 차단 유지 권장"
    else:
        reason = "필수 기능과 관련된 연결인지 확인하세요"
    return reason


def message(row, test=False):
    reason = summary(row)
    title = "luluctl · 연동 테스트 (합성 사건)" if test else "luluctl · 차단 검토"
    return (f"{title}  #{row['id'][:8]}\n"
            f"내장 AI · {DECISIONS[row['apple']]} / Hermes · {DECISIONS[row['hermes']]}\n"
            f"{reason}. 규칙 변경 없음.\n"
            f"분류 {row['category']} · 기본 규칙 허용 {row['allows']} / 차단 {row['blocks']}\n"
            "Mac에서 `luluctl review list`로 확인할 수 있습니다.")


def send(dm, body):
    # An uncertain send is never repeated automatically.
    response = run([Path.home() / ".local/bin/hermes", "send", "--json", "--to",
                    "slack:" + dm, "--file", "-"], body, 25)
    try:
        receipt = json.loads(response)
    except ValueError:
        return "unconfirmed"
    if (isinstance(receipt, dict) and receipt.get("success") is True and receipt.get("message_id")
            and not any(receipt.get(k) for k in ("error", "skipped", "partial_success"))):
        return "sent"
    return "unconfirmed"


def inspect_rules(app):
    import review
    items = [item for group in review.load().values() for item in group
             if item["app"] == app and not item["disabled"]]
    return tuple(sum(item["action"] == action for item in items) for action in ("allow", "block"))


def fingerprint(cfg):
    return digest(json.dumps(cfg, sort_keys=True))


def take(db, cfg):
    with spool.transaction(db):
        now = time.time()
        db.execute("DELETE FROM reviews WHERE id NOT IN (SELECT id FROM incidents)")
        db.execute("""UPDATE reviews SET done=-1 WHERE done=0 AND
                   (policy!=? OR id IN (SELECT id FROM incidents WHERE first<=?)
                    OR (attempt>=2 AND due<=?))""", (fingerprint(cfg), now - 120, now))
        row = db.execute("""SELECT r.*,i.first,i.app FROM reviews r JOIN incidents i USING(id)
                          WHERE done=0 AND r.due<=? ORDER BY (i.status='quiet'), i.first LIMIT 1""", (now,)).fetchone()
        if not row:
            return None
        db.execute("UPDATE reviews SET attempt=attempt+1,due=? WHERE id=?", (now+95, row["id"]))
        return dict(row)


def process(db, cfg, row):
    ident = row["id"]
    if row["allows"] is None:
        row["allows"], row["blocks"] = inspect_rules(row["app"])
        db.execute("UPDATE reviews SET allows=?,blocks=? WHERE id=?",
                   (row["allows"], row["blocks"], ident))
    if cfg.get("decision"):
        return decision.process(db,cfg,row)
    data = facts(row)
    for engine in ("apple", "hermes"):
        if row[engine] in ("waiting", "failed") and time.time() < row["first"] + 120:
            if settings() != cfg:
                raise Problem("review_settings_changed")
            if engine=="hermes" and cfg.get("owner_details"):
                import buttons
                import notice
                current=routing.lookup(db,ident)
                # Enrich the owner's question only. Neither automatic rule
                # eligibility nor quiet decisions use inferred app context.
                explain=current["state"] in ("ask","sending","question")
                info=notice.describe(current,discover=explain)
                row[engine]=evaluate(engine, buttons.analysis_facts(current,info),ident)
                if info.get("context"):
                    if len(_explanations)>=128 and ident not in _explanations:
                        _explanations.pop(next(iter(_explanations)),None)
                    text=_explanations.get(ident)
                    _explanations[ident]=dict(context=info["context"],
                                              text=text if isinstance(text,str) else None)
            else:
                row[engine] = evaluate(engine, data)
            db.execute(f"UPDATE reviews SET {engine}=? WHERE id=?", (row[engine], ident))
    if "failed" in (row["apple"], row["hermes"]) and row["attempt"] == 0:
        db.execute("UPDATE reviews SET due=? WHERE id=?", (time.time()+4, ident))
        return
    if time.time() >= row["first"] + 120 or settings() != cfg:
        db.execute("UPDATE reviews SET done=-1 WHERE id=?", (ident,))
        return
    route = db.execute("SELECT * FROM routing WHERE id=?", (ident,)).fetchone()
    if route:
        failed = "failed" in (row["apple"], row["hermes"])
        eligible = (row["target"] == "other" and cfg["dm"] and
                    all(row[k] in ("verify","narrow") for k in ("apple","hermes")))
        with spool.transaction(db):
            state = db.execute("SELECT state FROM routing WHERE id=?", (ident,)).fetchone()[0]
            if state not in ("ask","sending","question","reviewing") or (state=="reviewing" and eligible):
                _explanations.pop(ident,None)
            if state == "reviewing":
                state = "candidate" if eligible else "ask"
                db.execute("UPDATE routing SET state=?,changed=? WHERE id=?", (state,time.time(),ident))
            db.execute("""UPDATE reviews SET done=?,dm=CASE WHEN ?='quiet' THEN 'quiet'
                       ELSE dm END WHERE id=?""", (-1 if failed else 1, state, ident))
        return
    # Unrouted rows can be Apple-only or from a previous release. Never
    # replay an older question or submit another desktop notification.
    failed = "failed" in (row["apple"], row["hermes"])
    db.execute("UPDATE reviews SET done=? WHERE id=?", (-1 if failed else 1, ident))


def worker():
    with spool.connect(STATE, "desktop", "unified-log") as db:
        db.execute(decision.PROBE)
        while True:
            cfg = settings()
            row = take(db, cfg)
            if row:
                try:
                    process(db, cfg, row)
                except (Problem, OSError, ValueError):
                    db.execute("UPDATE reviews SET done=-1 WHERE id=?", (row["id"],))
            else:
                try:
                    decision.probe_worker(db,cfg)
                except Exception:
                    emit(error=True,issue="model_probe_failed")
            if not row:
                review_ready.wait(1)
                review_ready.clear()


def start(db):
    db.execute(SCHEMA)
    routing.install(db)
    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    delivery = threading.Thread(target=deliver_questions, daemon=True)
    delivery.start()
    updates = threading.Thread(target=update_questions, daemon=True)
    updates.start()
    return [thread, delivery, updates]


def update_questions():
    import buttons
    with spool.connect(STATE, "desktop","unified-log") as db:
        while True:
            buttons.refresh_ready(db)
            time.sleep(0.5)


def enqueue(db, ident, event):
    cfg = settings()
    if cfg.get("decision"):
        lane=routing.register(db,ident,event)
        quiet=lane in ("manual","muted")
        auto=False
        if not quiet and lane=="other" and cfg.get("owner_details") and cfg["apple"]:
            import recovery
            auto=recovery.possible_auto(db,event)
        db.execute("""INSERT INTO reviews(id,policy,category,target,apple,hermes,dm,done)
                      VALUES(?,?,?,?,?,'off',?,?)""",
                   (ident,fingerprint(cfg),event.category,event.target,"waiting" if auto else "off",
                    "quiet" if quiet else "waiting",int(quiet)))
        db.execute("INSERT INTO decisions VALUES(?,?,?,?,?,?)",
                   (ident,event.signal,"none","skipped",lane if quiet else "pending",time.time()))
        return
    if cfg["apple"] or cfg["hermes"]:
        if cfg["hermes"]:
            lane = routing.register(db, ident, event)
            if lane == "muted":
                db.execute("""INSERT INTO reviews(id,policy,category,target,apple,hermes,dm,done)
                           VALUES(?,?,?,?,'off','off','quiet',1)""",
                           (ident,fingerprint(cfg),event.category,event.target))
                return
            if lane in ("other","unverified") and cfg.get("owner_details"):
                import recovery
                if lane=="unverified" or not recovery.possible_auto(db,event):
                    db.execute("UPDATE routing SET state='ask' WHERE id=?",(ident,))
        statuses = ["waiting" if cfg[k] else "off" for k in ("apple", "hermes", "dm")]
        db.execute("""INSERT INTO reviews(id,policy,category,target,apple,hermes,dm)
                   VALUES(?,?,?,?,?,?,?)""",
                   (ident, fingerprint(cfg), event.category, event.target, *statuses))


def command(args):
    if args.action in ("show","decide","remembered","forget"):
        with spool.connect(STATE, "desktop") as db:
            routing.install(db)
            return routing.command(db,args)
    if args.action == "configure":
        configure(policy(args.apple, args.hermes, args.slack_dm, args.owner_details))
    cfg = settings()
    emit(kind="review_settings", apple=cfg["apple"], hermes=cfg["hermes"] and not cfg.get("decision",False),
         decision_model=cfg.get("decision",{}).get("model"), slack_dm=bool(cfg["dm"]), owner_details=cfg.get("owner_details",False))
    if args.action == "button-test":
        import buttons
        receipt=buttons.send("test")
        emit(kind="button_test",dm=receipt)
        return int(receipt!="sent")
    if args.action == "test" and cfg.get("decision"):
        return decision.command(args)
    if args.action == "test":
        sample = dict(id="a"*32, category="application", target="unverified", allows=1, blocks=1)
        for engine in ("apple", "hermes"):
            sample[engine] = evaluate(engine, facts(sample)) if cfg[engine] else "off"
        dm = "off"
        if args.send_test and cfg["dm"] and "failed" not in (sample["apple"], sample["hermes"]):
            dm = send(cfg["dm"], message(sample, True))
        emit(kind="synthetic_review", apple=sample["apple"], hermes=sample["hermes"], dm=dm)
        return int(dm == "unconfirmed" or "failed" in (sample["apple"], sample["hermes"]))
    if args.action == "list":
        if not (STATE / "luluctl-v1.sqlite").exists():
            return
        with spool.connect(STATE, "desktop") as db:
            db.execute(SCHEMA)
            routing.install(db)
            for row in db.execute("""SELECT id,first,app,category,target,allows,blocks,apple,hermes,dm,done,
                                    q.lane,q.state,d.model,d.vote,d.outcome FROM reviews JOIN incidents USING(id)
                                    LEFT JOIN routing q USING(id) LEFT JOIN decisions d USING(id)
                                    ORDER BY first DESC LIMIT 30"""):
                emit(kind="review", reason=summary(row) if row["done"] == 1 else None, **dict(row))


def question(row):
    short = row["id"][:8]
    if not re.fullmatch("[a-f0-9]{8}", short):
        raise Problem("invalid_id")
    category = {"system":"시스템", "application":"앱", "runtime":"실행 환경", "other":"기타"}[row["category"]]
    reason = summary(row) if row["done"] == 1 else "AI 검토가 끝나지 않아 차단을 유지 중입니다"
    when = time.strftime("%H:%M", time.localtime(row["first"]))
    return (f"Hermes · {when} {category} 연결 차단  #{short}\n{reason}.\n"
            "그때 사용 중인 기능이 멈췄나요? 24시간 안에 이 DM에 답해 주세요.\n"
            f"• `luluctl {short} 유지`  같은 연결에 대한 결정을 기억합니다.\n"
            f"• `luluctl {short} 점검`  원인과 가능한 조치를 확인해요.\n"
            f"답이 없으면 차단을 유지합니다. Mac에서 앱 확인  `luluctl review show {short} --names`")


def dispatch(db, cfg):
    row = db.execute("""SELECT r.*,i.first,i.last,i.total,i.app FROM routing q JOIN reviews r USING(id) JOIN incidents i USING(id)
        WHERE q.state='ask' AND i.first>? ORDER BY i.first LIMIT 1""", (time.time()-120,)).fetchone()
    if not row:
        return False
    ident = row["id"]
    if not routing.transition(db, ident, "ask", "sending", "sending"):
        return False
    if not cfg["dm"] or row["policy"] != fingerprint(cfg) or settings() != cfg or time.time() >= row["first"]+120:
        routing.fallback(db, ident, "sending")
        return True
    db.execute("UPDATE reviews SET dm='unconfirmed' WHERE id=?", (ident,))
    if cfg.get("owner_details"):
        import buttons
        receipt = buttons.send(ident,_explanations.pop(ident,None))
    else:
        receipt = send(cfg["dm"], question(row))
    with spool.transaction(db):
        if db.execute("""UPDATE routing SET state='question',changed=?
                      WHERE id=? AND state='sending'""", (time.time(),ident)).rowcount:
            db.execute("UPDATE reviews SET dm=? WHERE id=?", (receipt,ident))
            db.execute("UPDATE incidents SET status=? WHERE id=?",
                       ("dm" if receipt == "sent" else "pending",ident))
    return True


def deliver_questions():
    with spool.connect(STATE, "desktop","unified-log") as db:
        while True:
            if not dispatch(db,settings()):
                delivery_ready.wait(0.5)
                delivery_ready.clear()
