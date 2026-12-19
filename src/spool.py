"""Private single-owner outbox. A scan and its cursor commit together."""
from contextlib import contextmanager, closing
import os
from pathlib import Path
import sqlite3
import stat
import time

from common import Problem, digest

BACKFILL = 120
OVERLAP = 30
QUIET = 900
LEASE = 10
ATTEMPTS = 3
SCHEMA = """
CREATE TABLE config (version INTEGER, owner TEXT, source TEXT, origin REAL, cursor REAL, scans INTEGER, gaps INTEGER);
CREATE TABLE seen (key TEXT PRIMARY KEY, at REAL);
CREATE TABLE incidents (
    id TEXT PRIMARY KEY, app TEXT, first REAL, last REAL, total INTEGER,
    status TEXT DEFAULT 'pending', attempt INTEGER DEFAULT 0, due REAL DEFAULT 0, leased INTEGER DEFAULT 0);
CREATE INDEX by_app ON incidents(app, last);
"""


@contextmanager
def connect(folder, owner, source=None):
    directory = Path(folder)
    if source:
        directory.mkdir(mode=0o700, exist_ok=True)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise Problem("need_private_directory")
    path = directory / "luluctl-v1.sqlite"
    try:
        info = path.lstat()
    except FileNotFoundError:
        if not source:
            raise Problem("missing_state") from None
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        fresh = True
    else:
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1 or info.st_mode & 0o077):
            raise Problem("unsafe_state")
        fresh = False
    with closing(sqlite3.connect(path, isolation_level=None, timeout=3)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA synchronous=FULL")
        db.execute("PRAGMA fullfsync=ON")
        if fresh:
            now = time.time()
            db.executescript("BEGIN IMMEDIATE; " + SCHEMA)
            db.execute("INSERT INTO config VALUES(1,?,?,?,?,0,0)", (owner, source, now, now))
            db.commit()
        config = db.execute("SELECT * FROM config").fetchone()
        if not config or config["version"] != 1 or config["owner"] != owner:
            raise Problem("wrong_consumer_or_version")
        if source and config["source"] != source:
            raise Problem("source_mismatch")
        yield db


@contextmanager
def transaction(db):
    db.execute("BEGIN IMMEDIATE")
    try:
        yield
        db.commit()
    except BaseException:
        db.rollback()
        raise


def window(db, now):
    origin, cursor = db.execute("SELECT origin,cursor FROM config").fetchone()
    if now < cursor:
        raise Problem("clock_rollback")
    return max(origin, cursor - OVERLAP, now - BACKFILL), now - cursor > BACKFILL


def expire(db, now):
    db.execute("""UPDATE incidents SET status='expired'
                  WHERE status='pending' AND first <= ?""", (now - BACKFILL,))
    db.execute("""UPDATE incidents SET status='failed'
                  WHERE status='pending' AND attempt>=? AND due<=?""", (ATTEMPTS, now))


def ingest(db, records, started, now, enqueue=None, group=None):
    alerts = {}
    with transaction(db):
        floor, gap = window(db, started)
        floor = max(floor, now - BACKFILL)
        if now < started:
            raise Problem("clock_rollback")
        if now - started > BACKFILL:
            gap = True
        db.execute("DELETE FROM seen WHERE at < ?", (floor,))
        db.execute("DELETE FROM incidents WHERE last < ?", (now - 86400,))
        for event in records:
            if event.at < floor or event.at > now:
                continue
            if not db.execute("INSERT OR IGNORE INTO seen VALUES(?,?)",
                              (event.key, event.at)).rowcount:
                continue
            current = group(db, event) if group else db.execute("""SELECT id FROM incidents
                WHERE app=? AND last>=? AND first<=? ORDER BY last DESC LIMIT 1""",
                (event.app, event.at - QUIET, event.at + QUIET)).fetchone()
            if current:
                db.execute("""UPDATE incidents SET total=total+1,last=max(last,?)
                              WHERE id=?""", (event.at, current["id"]))
            else:
                ident = digest("incident:" + event.key)
                db.execute("""INSERT INTO incidents(id,app,first,last,total)
                              VALUES(?,?,?,?,1)""", (ident, event.app, event.at, event.at))
                if enqueue:
                    enqueue(db, ident, event)
                alerts[ident] = event
        expire(db, now)
        db.execute("UPDATE config SET cursor=?, scans=scans+1, gaps=gaps+?", (started, int(gap)))
    return alerts, gap


def claim(db, report_failure=True):
    with transaction(db):
        now = time.time()
        expire(db, now)
        row = db.execute("""SELECT * FROM incidents WHERE status='pending' AND due<=?
                            ORDER BY first,id LIMIT 1""", (now,)).fetchone()
        if row:
            attempt = row["attempt"] + 1
            until = min(now + LEASE, row["first"] + BACKFILL)
            db.execute("UPDATE incidents SET attempt=?,due=?,leased=1 WHERE id=?",
                       (attempt, until, row["id"]))
            return dict(kind="blocked", id=row["id"], app=row["app"], at=row["first"],
                        attempt=attempt, lease_until=until)
        unhealthy = db.execute("SELECT 1 FROM incidents WHERE status IN ('failed','expired')").fetchone()
    if unhealthy and report_failure:
        raise Problem("undelivered_check_status")
    return None


def settle(db, ident, attempt, success, accepted="acked"):
    with transaction(db):
        now = time.time()
        row = db.execute("SELECT * FROM incidents WHERE id=?", (ident,)).fetchone()
        if (not row or row["status"] != "pending" or not 1 <= attempt == row["attempt"]
                or not row["leased"] or not now < row["due"] <= now + LEASE or row["first"] < now - BACKFILL):
            raise Problem("invalid_or_expired_lease")
        status = accepted if success else ("failed" if attempt >= ATTEMPTS else "pending")
        db.execute("UPDATE incidents SET status=?,due=?,leased=0 WHERE id=?",
                   (status, now + 2 ** attempt, ident))
        return status


def status(db, now):
    with transaction(db):
        expire(db, now)
        config = dict(db.execute("SELECT * FROM config").fetchone())
        counts = dict(db.execute("SELECT status,count(*) FROM incidents GROUP BY status"))
        incidents = [dict(r) for r in db.execute("""SELECT id,app,first,last,total,status,attempt
                                                    FROM incidents ORDER BY last DESC LIMIT 50""")]
    age = now - config["cursor"]
    issues = []
    if not config["scans"]:
        issues.append("no_complete_scan")
    if age < 0 or age > 15:
        issues.append("scan_stale_or_clock_changed")
    if {"failed", "expired"} & counts.keys():
        issues.append("undelivered")
    return dict(config=config, counts=counts, incidents=incidents,
                scan_age_s=round(age, 3), issues=issues)
