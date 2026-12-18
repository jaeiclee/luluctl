"""Read one complete, bounded Unified Log snapshot. No state or rules access."""
from dataclasses import dataclass
from datetime import datetime
import json
import re
import subprocess
import time

from common import Problem, digest, label, wrapper_ref

SUBSYSTEM = "com.objective-see.lulu"
FORMAT = "blocked %{public}@ -> %{public}@ (rule: %{public}@)"
MESSAGE = re.compile(r"blocked (/[^\r\n]+?) -> (.+?) \(rule: (.+)\)", re.S)
LIMIT = 16 * 1024 * 1024


@dataclass(frozen=True)
class Block:
    at: float
    app: str
    key: str
    name: str
    category: str
    target: str
    wrapper: str | None = None


def wrapper_hint(path, detail):
    if "/Wrapper/" not in path or not path.endswith(".app"):
        return None
    rule = re.fullmatch(
        r"RULE: pid: (?:all|[0-9]+), path: ([^,]+), name: [^,]*, endpoint addr: ([^,]+), "
        r"endpoint port: ([0-9*]+), action: 0, type: ([0-9]+), disabled: 0, creation: .+", detail)
    if not rule:
        return None
    parent = rule[1].rpartition("/")[0]
    def canonical(value):
        return value.removeprefix("/private") if value.startswith("/private/var/") else value
    if canonical(parent) == canonical(path):
        return wrapper_ref(rule[1], rule[2], rule[3], int(rule[4]))
    return None


def snapshot(seconds):
    if not 1 <= seconds <= 900:
        raise Problem("invalid_window")
    try:
        result = subprocess.run(
            ["/usr/bin/log", "show", "--last", f"{seconds}s", "--style", "ndjson",
             "--predicate", f'subsystem == "{SUBSYSTEM}"'],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=12,
            env={"LC_ALL": "C"})
    except subprocess.TimeoutExpired:
        raise Problem("log_timeout") from None
    except OSError:
        raise Problem("log_unavailable") from None
    if result.returncode or result.stderr.strip():
        raise Problem("log_denied_or_failed")
    return result.stdout


def parse(raw, end):
    if len(raw) > LIMIT:
        raise Problem("snapshot_too_large")
    rows = raw.splitlines()
    if not rows:
        raise Problem("missing_snapshot")
    found = {}
    for index, line in enumerate(rows):
        try:
            row = json.loads(line)
        except (ValueError, RecursionError):
            raise Problem("broken_json") from None
        if not isinstance(row, dict):
            raise Problem("invalid_row")
        if "finished" in row:
            if (index != len(rows) - 1 or type(row["finished"]) is not int
                    or type(row.get("count")) is not int or row["count"] != index):
                raise Problem("incomplete_snapshot")
            return sorted(found.values(), key=lambda e: (e.at, e.key))
        if row.get("subsystem") != SUBSYSTEM or row.get("eventType") != "logEvent":
            raise Problem("unexpected_source")
        message, fmt = row.get("eventMessage"), row.get("formatString")
        stamp, boot, ticks = (row.get(k) for k in ("timestamp", "bootUUID", "machTimestamp"))
        if not all(isinstance(v, str) and v for v in (message, fmt, stamp, boot)):
            raise Problem("missing_field")
        if type(ticks) is not int or ticks < 0:
            raise Problem("missing_clock")
        try:
            when = datetime.fromisoformat(stamp)
            if when.tzinfo is None:
                raise ValueError
            at = when.timestamp()
        except (ValueError, OverflowError, OSError):
            raise Problem("invalid_time") from None
        if at > end + 1:
            raise Problem("clock_skew")
        if re.search(r"(?i)<(?:private|redacted|sensitive|decode:.*?|mask\..*?)>|\[redacted\]", message):
            raise Problem("redacted")
        if fmt != FORMAT and not message.startswith("blocked "):
            continue
        match = MESSAGE.fullmatch(message)
        if (not match or fmt != FORMAT or not str(row.get("processImagePath", "")).endswith(
                "/com.objective-see.lulu.extension")):
            raise Problem("unknown_block_format")
        path = match[1]
        if " -> " in match[2] or path.endswith("/") or "\x00" in path:
            raise Problem("ambiguous_path")
        app = digest(path)
        key = digest(f"{boot}:{ticks}:{app}")
        category = "other"
        if path.startswith(("/System/", "/usr/libexec/", "/usr/sbin/")):
            category = "system"
        elif re.fullmatch(r"(python[.0-9]*|node|ruby|java|deno|bun)", label(path).lower()):
            category = "runtime"
        elif ".app/Contents/" in path:
            category = "application"
        # Only a heuristic. Never export a hostname, port or the input string.
        telemetry = re.search(r"(?i)(?:^|[.-])(telemetry|metrics|analytics|crashlytics)(?:[.:-]|$)", match[2])
        target = "telemetry" if telemetry else "other"
        found[key] = Block(at, app, key, label(path), category, target, wrapper_hint(path, match[3]))
    raise Problem("missing_footer")


def read(seconds, fixture=None):
    raw = snapshot(seconds) if fixture is None else fixture.read(LIMIT + 1)
    return parse(raw, time.time())
