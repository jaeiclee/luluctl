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

STATE = Path.home() / "Library/Application Support/luluctl"
CONFIG = STATE / "review.json"
DECISIONS = {"keep": "차단 유지", "verify": "원인 확인", "narrow": "제한적 예외 검토",
             "failed": "검토 실패", "off": "꺼짐", "waiting": "대기"}
SCHEMA = """CREATE TABLE IF NOT EXISTS reviews (
 id TEXT PRIMARY KEY, policy TEXT, category TEXT, target TEXT,
 allows INTEGER, blocks INTEGER, apple TEXT, hermes TEXT, dm TEXT,
 attempt INTEGER DEFAULT 0, due REAL DEFAULT 0, done INTEGER DEFAULT 0)"""


def policy(apple, hermes, dm):
    if type(apple) is not bool or type(hermes) is not bool:
        raise Problem("invalid_policy")
    if dm is not None and (not hermes or not re.fullmatch(r"D[A-Z0-9]{8,16}", dm)):
        raise Problem("need_hermes_and_direct_message_id")
    return dict(apple=apple, hermes=hermes, dm=dm)


def settings():
    if not CONFIG.exists():
        return policy(False, False, None)
    info = CONFIG.lstat()
    if CONFIG.is_symlink() or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise Problem("unsafe_review_settings")
    return policy(**json.loads(CONFIG.read_text()))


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
            or row["target"] not in ("other", "telemetry")
            or not all(type(row[k]) is int and 0 <= row[k] < 1000000 for k in ("allows", "blocks"))):
        raise Problem("invalid_review_data")
    return "class={category} target={target} allows={allows} blocks={blocks}".format(**row)


def evaluate(engine, data):
    package = Path(sys.argv[0]).absolute()
    if engine == "apple":
        result = run([package.parent.parent / "MacOS/luluctl", "_review"], data, 15)
    else:
        python = Path.home() / ".hermes/hermes-agent/venv/bin/python"
        result = run([python, "-I", "-B", package, "_hermes", data], "", 45)
        result = result.splitlines()[-1].removeprefix("decision=") if result.startswith("decision=") else ""
    return result if result in ("keep", "verify", "narrow") else "failed"


def summary(row):
    if not re.fullmatch("[0-9a-f]{32}", row["id"]):
        raise Problem("invalid_id")
    facts(row)
    verdicts = [row[k] for k in ("apple", "hermes") if row[k] != "off"]
    if row["target"] == "telemetry":
        reason = "진단 데이터 전송 가능성. 차단 유지 권장"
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
                          WHERE done=0 AND r.due<=? ORDER BY i.first LIMIT 1""", (now,)).fetchone()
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
    data = facts(row)
    for engine in ("apple", "hermes"):
        if row[engine] in ("waiting", "failed") and time.time() < row["first"] + 120:
            if settings() != cfg:
                raise Problem("review_settings_changed")
            row[engine] = evaluate(engine, data)
            db.execute(f"UPDATE reviews SET {engine}=? WHERE id=?", (row[engine], ident))
    if "failed" in (row["apple"], row["hermes"]) and row["attempt"] == 0:
        db.execute("UPDATE reviews SET due=? WHERE id=?", (time.time()+4, ident))
        return
    if time.time() >= row["first"] + 120 or settings() != cfg:
        db.execute("UPDATE reviews SET done=-1 WHERE id=?", (ident,))
        return
    if cfg["dm"] and row["dm"] == "waiting":
        db.execute("UPDATE reviews SET dm='unconfirmed' WHERE id=?", (ident,))
        row["dm"] = send(cfg["dm"], message(row))
        db.execute("UPDATE reviews SET dm=? WHERE id=?", (row["dm"], ident))
    if time.time() < row["first"] + 120:
        import desktop
        desktop.submit(ident, "#" + ident[:8] + " " + summary(row))
    failed = row["dm"] == "unconfirmed" or "failed" in (row["apple"], row["hermes"])
    db.execute("UPDATE reviews SET done=? WHERE id=?", (-1 if failed else 1, ident))


def worker():
    with spool.connect(STATE, "desktop", "unified-log") as db:
        while True:
            cfg = settings()
            row = take(db, cfg)
            if row:
                try:
                    process(db, cfg, row)
                except (Problem, OSError, ValueError):
                    db.execute("UPDATE reviews SET done=-1 WHERE id=?", (row["id"],))
            time.sleep(1)


def start(db):
    db.execute(SCHEMA)
    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    return thread


def enqueue(db, ident, event):
    cfg = settings()
    if cfg["apple"] or cfg["hermes"]:
        statuses = ["waiting" if cfg[k] else "off" for k in ("apple", "hermes", "dm")]
        db.execute("""INSERT INTO reviews(id,policy,category,target,apple,hermes,dm)
                   VALUES(?,?,?,?,?,?,?)""",
                   (ident, fingerprint(cfg), event.category, event.target, *statuses))


def command(args):
    if args.action == "configure":
        configure(policy(args.apple, args.hermes, args.slack_dm))
    cfg = settings()
    emit(kind="review_settings", apple=cfg["apple"], hermes=cfg["hermes"], slack_dm=bool(cfg["dm"]))
    if args.action == "test":
        sample = dict(id="a"*32, category="application", target="telemetry", allows=1, blocks=1)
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
            for row in db.execute("""SELECT id,first,app,category,target,allows,blocks,apple,hermes,dm,done
                                    FROM reviews JOIN incidents USING(id) ORDER BY first DESC LIMIT 30"""):
                emit(kind="review", reason=summary(row) if row["done"] == 1 else None, **dict(row))
