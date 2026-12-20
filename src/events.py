"""Read one complete, bounded Unified Log snapshot. No state or rules access."""
from dataclasses import dataclass
from datetime import datetime
import ipaddress
import json
import re
import subprocess
import time

from common import Problem, digest, label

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
    rule_ref: str | None
    scope: str
    alias_ref: str | None = None
    manual: bool = False
    # Only a routing hint. The coordinator always reads its own evidence.
    recovery_peer: str | None = None
    legacy_scope: str | None = None
    signal: str = "unknown"
    request_host: str | None = None
    web_site: str | None = None  # transient, app-scoped digest or empty for a numeric peer


# LuLu can report a numeric peer while its matched rule names the DNS service.
RULE = re.compile(r"RULE: pid: (?:all|[0-9]+), path: ([^,]+), name: [^,]*, endpoint addr: ([^,]+), "
                  r"endpoint port: ([0-9*]+), action: 0, type: ([0-9]+), disabled: 0, "
                  r"creation: [^,]+, expiration: .+")
CAUTION = re.compile(r"(?:^|[.-])(?:telemetry|metrics|analytics|crashlytics)(?:[.:-]|$)"
                         r"|(?:^|[.])sentry[.]io(?::[0-9]+)?$", re.I)


def rule_ref(path, host, port):
    return digest(json.dumps([path, host, port]))


def consistent(peer, host, port):
    address, sep, service = peer.rpartition(":")
    if not sep or not address or service != port or not re.fullmatch("[1-9][0-9]{0,4}", port):
        return False
    if int(port) > 65535 or not re.fullmatch("[a-zA-Z0-9.:_-]+", host):
        return False
    if address.lower() == host.lower():
        return True
    # A numeric peer can have matched a DNS rule. Two different literal
    # addresses or two different names are not sufficient evidence.
    try:
        ipaddress.ip_address(address.removeprefix("[").removesuffix("]"))
    except ValueError:
        return False
    return bool(re.fullmatch(r"(?:[a-zA-Z0-9_-]+[.])+[a-zA-Z]{2,63}", host))


def classify(path, peer, detail):
    rule = RULE.fullmatch(detail)
    scope = digest(json.dumps([path, peer, detail]))
    # Keep is about this exact rule. A rotating numeric peer is incidental
    # only when the log explicitly names a consistent, permanent DNS rule.
    if (rule and rule[4] in ("3", "4") and detail.startswith("RULE: pid: all, ")
            and detail.endswith(", expiration: never") and consistent(peer, rule[2], rule[3])
            and re.fullmatch(r"(?:[a-zA-Z0-9-]+[.])+[a-zA-Z]{2,63}", rule[2])):
        scope = digest(json.dumps([path, rule[2] + ":" + rule[3], detail]))
    ref = alias = None
    if rule and rule[4] == "3" and detail.startswith("RULE: pid: all, ") and (
            detail.endswith(", expiration: never") and consistent(peer, rule[2], rule[3])):
        if rule[1] == path:
            ref = rule_ref(path, rule[2], rule[3])
        elif re.fullmatch(r"[a-zA-Z0-9_-]+(?:[.][a-zA-Z0-9_-]+)+", rule[1]):
            alias = rule_ref(rule[1], rule[2], rule[3])
        elif ("/Wrapper/" in path and path.endswith(".app") and "/Wrapper/" in rule[1]
              and rule[1].split("/Wrapper/")[-1] == path.split("/Wrapper/")[-1] + "/" + path.rsplit("/", 1)[-1][:-4]):
            # iOS wrappers move between temporary containers. Only an exact
            # manual rule path, endpoint and port in the live archive count.
            ref = rule_ref(rule[1], rule[2], rule[3])
    # Keywords can veto recovery, but cannot establish the purpose of traffic.
    uncertain = (CAUTION.search(peer) or (rule and CAUTION.search(rule[2]))
                 or (detail != "(null)" and (not rule or rule[1] != path or rule[4] != "4")))
    return "unverified" if uncertain else "other", ref, scope, alias


def service_signal(path, peer, detail):
    rule = RULE.fullmatch(detail)
    addr, _, port = peer.rpartition(":")
    if rule and consistent(peer,rule[2],rule[3]):
        addr = rule[2]
        if (rule[1]==path and rule[4]=="4" and detail.startswith("RULE: pid: all, ")
                and detail.endswith(", expiration: never") and port=="443"
                and (addr in ("firebaselogging-pa.googleapis.com","app-measurement.com")
                     or re.fullmatch(r"o[0-9]+[.]ingest(?:[.][a-z]{2})?[.]sentry[.]io",addr))):
            return "diagnostic"
    if rule and consistent(peer,rule[2],rule[3]) and port=="443" and addr in (
            "firebaselogging-pa.googleapis.com","app-measurement.com","firebase-settings.crashlytics.com",
            "sentry-relay.rbxinfra.com"):
        return "reporting"
    if CAUTION.search(addr) or re.search(r"(?i)(?:^|[.-])(?:metrics|sentry|tracking|telemetry|analytics|logs|tracing)(?:[.-]|$)",addr):
        return "suspected"
    if port in ("53","853","5353"):
        return "dns"
    try:
        ipaddress.ip_address(addr.strip("[]"))
        return "numeric" if detail=="(null)" else "unknown"
    except ValueError:
        if (not CAUTION.search(addr) and re.search(
                r"^(?:api[s]?|auth|login|accounts|create|setup|update[s]?|registry|download|assets|raw|clientsettingscdn|prod[.]docsiteassets)[.]",addr)):
            return "functional"
        if addr in ("github.com","pypi.org","chatgpt.com"):
            return "functional"
        return "unknown"


def shared_runtime(path):
    if ".app/" in path:
        return False
    return bool(re.fullmatch(r"python[0-9.]*|ruby|node|deno|bun|perl",label(path).lower())
                or re.search(r"/Python[.]framework/Versions/[0-9.]+/Resources/Python[.]app$",path))


def web_site(path,peer,detail,signal):
    """Only unidentified HTTPS traffic. Never use this evidence for a grant."""
    if signal not in ("numeric","unknown") or not shared_runtime(path):
        return None
    addr,_,port=peer.rpartition(":")
    if port!="443":
        return None
    try:
        ip=ipaddress.ip_address(addr.strip("[]"))
        if not ip.is_global or ip.is_multicast:
            return None
    except ValueError:
        return None
    if detail=="(null)" and signal=="numeric":
        return ""
    rule=RULE.fullmatch(detail)
    if (not rule or rule[1]!=path or rule[4]!="4" or not consistent(peer,rule[2],rule[3])
            or not detail.startswith("RULE: pid: all, ") or not detail.endswith(", expiration: never")):
        return None
    host=rule[2].lower()
    if (not re.fullmatch(r"(?:[a-z0-9-]+[.])+[a-z]{2,63}",host)
            or host.split(".")[-1] in ("local","lan","internal","home","corp","localhost","arpa","onion")
            or re.search(r"(?:^|[.-])(?:api[s]?|auth|login|accounts|update[s]?|registry|download|packages|"
                         r"pypi|pythonhosted|rubygems|npmjs|nuget|crates|maven|golang|github|sso|oauth)(?:[.-]|$)",host)):
        return None
    return digest(path+"\0"+host)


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
        signal=service_signal(path,match[2],match[3])
        matched=RULE.fullmatch(match[3])
        host=(digest(matched[2]) if matched and matched[4]=="4" and matched[3]=="443"
              and matched[1]==path and consistent(match[2],matched[2],matched[3]) else None)
        found[key] = Block(at, app, key, label(path), category, *classify(path, match[2], match[3]),
                           recovery_peer=digest(match[2].lower()),
                           legacy_scope=digest(json.dumps([path, match[2], match[3]])),
                           signal=signal,request_host=host,web_site=web_site(path,match[2],match[3],signal))
    raise Problem("missing_footer")


def read(seconds, fixture=None):
    raw = snapshot(seconds) if fixture is None else fixture.read(LIMIT + 1)
    return parse(raw, time.time())


def wakeup(observer=None):
    """Wake the existing snapshot reader. Stream data never advances the cursor."""
    import threading
    from common import emit
    signal = threading.Event()

    def listen():
        for delay in (1, 3, None):
            try:
                cmd = ["/usr/bin/log","stream","--style","ndjson","--predicate",
                       f'subsystem == "{SUBSYSTEM}" AND eventMessage BEGINSWITH "blocked "']
                if observer:
                    cmd[2:2]=["--level","debug"]
                    cmd[-1]=(f'subsystem == "{SUBSYSTEM}" AND (eventMessage BEGINSWITH "blocked " OR '
                             '(eventMessage BEGINSWITH "found matching rule for " AND eventMessage CONTAINS "action: 0,") OR '
                             'eventMessage CONTAINS "resolver DNS on the app" OR '
                             'eventMessage BEGINSWITH "passive mode: action is \'block\'")')
                with subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL, env={"LC_ALL":"C"}) as proc:
                    try:
                        for line in proc.stdout:
                            if line.startswith(b"Filtering the log data"):
                                continue
                            item = json.loads(line)
                            if observer and isinstance(item,dict):
                                try:
                                    observer(item)
                                except (ValueError,KeyError,TypeError,AttributeError,OverflowError):
                                    emit(error=True,issue="invalid_task_hint")
                                if item.get("formatString")!=FORMAT and not item.get("eventMessage","").startswith("blocked "):
                                    continue
                            if (item.get("subsystem")!=SUBSYSTEM or item.get("formatString")!=FORMAT
                                    or not MESSAGE.fullmatch(item.get("eventMessage",""))):
                                raise Problem("unexpected_stream")
                            signal.set()
                    finally:
                        if proc.poll() is None:
                            proc.terminate()
            except (OSError, ValueError, Problem, AttributeError, TypeError):
                pass
            emit(error=True, issue="stream_unavailable_using_snapshots", retry_after=delay)
            if delay is None:
                return
            time.sleep(delay)

    threading.Thread(target=listen, daemon=True).start()
    return signal
