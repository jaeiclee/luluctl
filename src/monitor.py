"""Bounded log-reader recovery, independent of firewall rule decisions."""
import json
import os
import sqlite3
import stat
import tempfile
import time

from common import Problem, emit

DELAYS = (2, 5, 15, 30)
STABLE = 600
CAPACITY = 256
PHASES = {"startup", "workers", "cursor", "read", "review", "commit", "delivery", "fallback", "guard", "legacy"}
TRANSIENT = {"log_timeout", "log_denied_or_failed", "missing_snapshot", "missing_footer",
             "incomplete_snapshot", "database_busy"}
CODES = TRANSIENT | {"review_worker_stopped", "unknown_block_format", "clock_skew", "clock_rollback",
                     "broken_json", "invalid_row", "missing_field", "redacted", "unexpected_source",
                     "missing_clock", "invalid_time", "ambiguous_path", "snapshot_too_large",
                     "log_unavailable", "io_or_state_failure", "unexpected_failure", "process_interrupted",
                     "starting", "running", "stable", "monitor_error", "failed", "backfill_truncated", "restart_limit",
                     "unsafe_state", "wrong_consumer_or_version", "source_mismatch", "need_private_directory",
                     "invalid_review_data", "unsafe_review_settings", "review_settings_changed",
                     "history_invalid", "history_write_failed", "database_error", "io_error"}


def atomic(path, data):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as stream:
        try:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(stream.name, path)
        finally:
            if os.path.exists(stream.name):
                os.unlink(stream.name)


def history(folder):
    path = folder / "monitor.health"
    try:
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_nlink != 1 or info.st_size > 32768):
            raise Problem("history_invalid")
        rows = json.loads(path.read_text())
    except FileNotFoundError:
        return []
    except (ValueError, OSError, RecursionError):
        raise Problem("history_invalid") from None
    if not isinstance(rows, list) or len(rows) > CAPACITY:
        raise Problem("history_invalid")
    for row in rows:
        if isinstance(row, list) and len(row) == 3:  # v0.12.0 had no phase or restart count
            row.extend(["legacy", None])
        if not (isinstance(row, list) and len(row) == 5
                and type(row[0]) is int and 0 <= row[0] < 4102444800
                and isinstance(row[1], str) and row[1] in CODES
                and type(row[2]) is int and row[2] in (0, *DELAYS)
                and isinstance(row[3], str) and row[3] in PHASES
                and (row[4] is None or type(row[4]) is int and 0 <= row[4] <= 3)):
            raise Problem("history_invalid")
    return rows


def starts(folder):
    path = folder / "monitor.starts"
    if not path.exists():
        return 0
    if path.is_symlink() or path.stat().st_size != 1:
        raise Problem("invalid_monitor_guard")
    value = path.read_bytes()
    if value not in (b"1", b"2", b"3", b"4", b"5"):
        raise Problem("invalid_monitor_guard")
    return int(value)


def timeline(folder, count):
    rows = history(folder)
    if count == 5:
        # This final launch never enters Python. The guard file is its receipt.
        at = int((folder / "monitor.starts").stat().st_mtime)
        stop = [at, "restart_limit", 0, "guard", 3]
        if not rows or rows[-1] != stop:
            rows.append(stop)
    return rows[-CAPACITY:]


def reset_guard(folder):
    # Called only at explicit start, with the previous job unloaded.
    try:
        if starts(folder) == 5:
            atomic(folder / "monitor.health", json.dumps(timeline(folder, 5)))
    except (Problem, OSError):
        emit(error=True, issue="history_write_failed")
    (folder / "monitor.starts").unlink(missing_ok=True)


def show_history(folder):
    rows = timeline(folder, starts(folder))
    if not rows:
        raise Problem("missing_monitor_history")
    for at, code, delay, phase, restarts in rows:
        stamp = time.strftime("%Y-%m-%d %H:%M:%S %z", time.localtime(at))
        retry = f" · {delay}초 후 재시도" if delay else ""
        count = f" · 재시작 {restarts}/3" if restarts is not None else ""
        print(f"{stamp}  {phase}  {code}{retry}{count}")


def status(folder):
    count = starts(folder)
    try:
        rows = timeline(folder, count)
    except Problem:
        rows = []
        issue = "history_invalid"
    else:
        issue = None
    return dict(restarts=max(0, min(3, count-1)), limit=3, stopped=count==5, history_issue=issue,
                history=[dict(at=t, code=c, delay_s=d, phase=p, restarts=n) for t,c,d,p,n in rows[-12:]])


def error_code(exc):
    if isinstance(exc, Problem):
        return str(exc) if str(exc) in CODES else "monitor_error"
    if isinstance(exc, sqlite3.OperationalError) and getattr(exc, "sqlite_errorcode", 0) in (
            sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
        return "database_busy"
    if isinstance(exc, sqlite3.Error):
        return "database_error"
    return "io_error" if isinstance(exc, OSError) else "unexpected_failure"


class Health:
    def __init__(self, folder):
        self.folder = folder
        self.failures = 0
        self.since = self.last = None
        self.reset = False
        self.phase = "startup"
        self.terminal = False
        self.rows = []
        self.restarts = 0
        if folder:
            self.restarts = max(0, starts(folder) - 1)
            try:
                self.rows = history(folder)
            except Problem:
                self.record("history_invalid")
            if self.restarts and self.rows and (self.rows[-1][1] in ("running", "stable", "starting")
                                                or self.rows[-1][2]):
                self.record("process_interrupted")
            self.record("starting")

    def record(self, code, delay=0):
        if not self.folder:
            return
        phase = self.phase if self.phase in PHASES else "startup"
        delay = delay if type(delay) is int and delay in DELAYS else 0
        row = [int(time.time()), code if code in CODES else "monitor_error", delay, phase, self.restarts]
        self.rows = self.rows[1-CAPACITY:] + [row]
        try:
            atomic(self.folder / "monitor.health", json.dumps(self.rows))
        except OSError:
            # A diagnostics failure must not take down the scanner or reset the guard.
            self.rows[-1] = [row[0], "history_write_failed", 0, phase, self.restarts]
            emit(error=True, issue="history_write_failed")

    def failed(self, exc):
        if not self.terminal:
            self.record(error_code(exc))
            self.terminal = True

    def success(self):
        now = time.monotonic()
        if self.last is None or now-self.last > 15:
            self.since = now
        if self.failures or self.last is None:
            self.record("running")
        self.failures = 0
        self.last = now
        if self.folder and not self.reset and now-self.since >= STABLE:
            self.phase = "guard"
            atomic(self.folder / "monitor.starts", "1")
            self.restarts = 0
            self.reset = True
            self.record("stable")

    def run(self, scan, fallback):
        import desktop
        self.terminal = False
        while True:
            try:
                return scan()
            except Exception as exc:
                code = error_code(exc)
                if code not in TRANSIENT or self.failures >= len(DELAYS):
                    self.failed(exc)
                    if not self.folder:
                        desktop.submit(desktop.STOPPED, "Run luluctl doctor to check log access.")
                    raise
                delay = DELAYS[self.failures]
                self.record(code, delay)
                self.failures += 1
                self.last = None
                emit(error=True, issue=code, retry_after=delay)
                if code != "database_busy":
                    self.phase = "fallback"
                    try:
                        fallback()
                    except Exception as failure:
                        self.failed(failure)
                        raise
                time.sleep(delay)
