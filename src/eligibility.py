"""Validate passive blocks and exact, separately authorized grants. No I/O."""
from dataclasses import dataclass
import hashlib
import ipaddress
import json
import plistlib
import re
import uuid

from common import Problem, digest

APPLE_EPOCH = 978307200
FRESH = 120
OWNER_WINDOW = 900
TRACKING = re.compile(
    r"sentry|crash|firebase|analytic|measurement|telemetry|mixpanel|amplitude|doubleclick|"
    r"scorecardresearch|appsflyer|appmeasure|adjust|branch\.io|ingest\.|tapdb|thinkingdata|"
    r"bdurl|app-ads-services|datacollection|metric|tracking|tracker|beacon|diagnostic|"
    r"statistics|segment\.io|newrelic|datadog|bugsnag|appcenter|adservice|admob|"
    r"(?:^|[.-])(?:ads?|events?|logs?|stats?|usage|collect|report|pixel|monitor)(?:[.-]|$)", re.I)


def require(condition, reason):
    if not condition:
        raise Problem(reason)


def local_endpoint(value):
    host,_,port=value.rpartition(":")
    try:
        ip=ipaddress.IPv4Address(host)
    except ValueError:
        raise Problem("invalid_local_address") from None
    require(str(ip)==host and any(ip in ipaddress.ip_network(s) for s in
            ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")) and
            re.fullmatch("[1-9][0-9]{3,4}",port) and 1024<=int(port)<=65535,
            "invalid_local_endpoint")
    return host,port


def endpoint(value, *, grant=False):
    host, sep, port = value.rpartition(":")
    host = host.lower()
    if grant:
        require(sep and re.fullmatch("[1-9][0-9]{0,4}", port) and int(port) <= 65535, "bad_port")
        require(not re.search(r"token|secret|xox.|sk-|[a-z0-9_-]{24}",host)
                and host.split(".")[-1] not in ("local","lan","internal","localhost","home","arpa",
                                                "corp","test","invalid","onion"), "private_host")
        try:
            addr = ipaddress.IPv4Address(host)
        except ValueError:
            pass
        else:
            require(addr.is_global and not addr.is_multicast and str(addr)==host, "private_address")
            return host, port
    else:
        require(sep and port in ("53", "80", "443"), "nonstandard_port")
    require(1 < len(host) <= 253 and "." in host and not TRACKING.search(host),
            "telemetry_or_unknown")
    require(all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
                and not part.startswith("xn--") for part in host.split(".")), "ambiguous_host")
    require(re.fullmatch("[a-z]{2,63}", host.split(".")[-1]), "ip_or_invalid")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return host, port
    raise Problem("ip_or_invalid")


def decode(raw):
    arch = plistlib.loads(raw)
    items = arch["$objects"]
    require(arch["$archiver"] == "NSKeyedArchiver" and items[0] == "$null", "bad_archive")

    def val(x):
        if isinstance(x, plistlib.UID):
            return items[int(x)] if int(x) else None
        return x

    def mapping(ref):
        node = val(ref)
        pairs = {val(k): val(v) for k, v in zip(node["NS.keys"], node["NS.objects"], strict=True)}
        require(len(pairs) == len(node["NS.keys"]), "duplicate_key")
        return pairs

    result = []
    for key, entry in mapping(arch["$top"]["root"]).items():
        for ref in mapping(entry)["rules"]["NS.objects"]:
            rule = {k: val(v) for k, v in val(ref).items()}
            require(rule.get("key") == key and type(rule.get("action")) is int
                    and rule["action"] in (0, 1), "inconsistent_rule")
            result.append(rule)
    return result


def permanent(r):
    return (r.get("isDisabled") in (None, 0) and r.get("pid") is None
            and r.get("expiration") is None and r.get("scope") in (None, 0, 1)
            and r.get("isEndpointAddrRegex") == 0 and r.get("endpointHost") in (None, r.get("endpointAddr"))
            and r.get("uuid") and isinstance(r.get("path"), str))


def token(r):
    keys = ("uuid", "key", "path", "endpointAddr", "endpointPort", "protocol", "scope")
    return digest(json.dumps([r.get(k) for k in keys]))


def prior(r):
    return (r.get("type") == 3 and r.get("action") == 1 and permanent(r)
            and isinstance(r["key"], str) and not r["key"].startswith(("/", "*"))
            and r["path"].startswith("/") and "*" not in r["path"])


def baseline(rules):
    return sorted(token(r) for r in rules if prior(r))


@dataclass(frozen=True, repr=False)
class Evidence:
    at: float
    path: str
    host: str
    port: str
    pid: int
    sender: str
    detail: str
    peer: str = ""


@dataclass(frozen=True, repr=False)
class Plan:
    evidence: Evidence
    key: str
    uid: str
    before: str
    ref: str
    grant: bool = False

    @property
    def lifetime(self):
        return OWNER_WINDOW if self.grant else FRESH


def select(raw, ev, key, armed, now, *, grant=False, local=False, task=False, first_task=False):
    if task:
        require(grant and not local and key==ev.path and key.startswith("/opt/homebrew/Cellar/python@")
                and key.endswith("/Resources/Python.app") and ev.port=="443" and (first_task or ev.detail!="(null)")
                and now-ev.at<FRESH,"invalid_task_plan")
    window = OWNER_WINDOW if grant else FRESH
    require(armed["since"] <= ev.at <= now and now - ev.at < window, "stale")
    peer=ev.host+":"+ev.port
    pair=local_endpoint(peer) if local and grant else endpoint(peer,grant=grant)
    require(pair==(ev.host,ev.port) and (not local or grant),"endpoint_mismatch")
    require(ev.path.startswith("/") and (not key.startswith(("/", "*", "-")) or
            ((local or task) and key==ev.path and key.startswith("/opt/homebrew/Cellar/"))),"identity")
    rules = decode(raw)
    hits = []
    permits = []
    for r in rules:
        path = r["path"]
        same = r["key"] == key
        related = (same or path == ev.path or path == "*" or r.get("scope") == 2
                   or (path.endswith("/*") and ev.path.startswith(path[:-1])))
        if grant and same and r["action"] == 1:
            require((r.get("endpointAddr") or "").lower()!=ev.host or r.get("endpointPort")!=ev.port,
                    "existing_exact_permit")
        if not related or r.get("isDisabled"):
            continue
        host, port = r.get("endpointAddr"), r.get("endpointPort")
        if r["action"] == 1:
            if (same and path == ev.path and prior(r) and token(r) in armed["permits"]
                    and host in ("*", ev.host) and port in ("*", ev.port)
                    and r.get("protocol") in (None, 0)):
                permits.append(r)
            continue
        if port not in (None, "*", ev.port):
            continue
        require(r.get("isEndpointAddrRegex") == 0, "pattern_deny")
        if host not in (None, "*", "0.0.0.0/0", "::/0"):
            relevant = {ev.host}
            if grant and ev.peer:
                relevant.add(ev.peer)
            if host.lower() not in relevant and (r.get("endpointHost") or "").lower() not in relevant:
                continue
        require(same and path == ev.path and r["type"] == 4 and permanent(r)
                and host == ev.host and port == ev.port and r.get("scope") in (None, 1), "protected_deny")
        hits.append(r)
    if grant:
        require(not permits, "already_covered")
    else:
        require(permits, "no_prior_permission")
    require(len(hits) == 1, "not_one_passive_rule")
    target = hits[0]
    uid = target["uuid"]
    if grant:
        # Check the existing paths before writing. Refuse the change
        # unless it will append just one rule to the existing array.
        arch = plistlib.loads(raw)
        objects = arch["$objects"]
        def field(obj, name):
            return next((objects[int(v)] for k,v in zip(obj["NS.keys"],obj["NS.objects"],strict=True)
                         if objects[int(k)]==name),None)
        entry = field(objects[int(arch["$top"]["root"])], key)
        paths = field(entry, "paths")
        require(paths is None or any(objects[int(v)]==ev.path for v in paths["NS.objects"]),
                "unregistered_path")
    require(str(uuid.UUID(uid)) == uid.lower()
            and sum(r.get("uuid") == uid for r in rules) == 1, "ambiguous_uuid")
    created = target["creation"]["NS.time"] + APPLE_EPOCH
    require(armed["since"] <= created <= now and abs(created - ev.at) <= FRESH
            and now - created < window, "old_deny")
    if first_task:
        require(task and ev.detail=="(null)" and abs(created-ev.at)<=1,"not_first_task")
    # First passive verdicts may be logged before the new rule is attached.
    detail = f", endpoint addr: {ev.host}, endpoint port: {ev.port}, action: 0, type: 4, disabled: 0,"
    require(ev.detail == "(null)" or (ev.detail.startswith("RULE: ") and detail in ev.detail
            and ev.detail.count("endpoint addr:") == 1), "different_verdict")
    return Plan(ev, key, uid, hashlib.sha256(raw).hexdigest(),
                digest(json.dumps([key, ev.host, ev.port])), grant)


def check_delta(before, after, uid):
    """The bundled writer appends a single NSNumber and changes one UID."""
    left, right = plistlib.loads(before), plistlib.loads(after)
    objects = left["$objects"]
    matches = [r for r in objects if isinstance(r, dict) and isinstance(r.get("uuid"), plistlib.UID)
               and objects[int(r["uuid"])] == uid and "action" in r]
    require(len(matches) == 1, "ambiguous_object")
    matches[0]["isDisabled"] = plistlib.UID(len(objects))
    objects.append(1)
    require(left == right, "unexpected_change")


def check_append(before, after, plan, *, local_path=False):
    """Verify one append to the existing signed item's array. No changed objects elsewhere."""
    require(plan.grant and hashlib.sha256(before).hexdigest() == plan.before, "wrong_grant")
    left, right = plistlib.loads(before), plistlib.loads(after)
    old = left["$objects"]
    end = len(old)
    new = right["$objects"]
    require(end < len(new) <= end+24, "unexpected_size")
    def field(obj, name):
        pairs = zip(obj["NS.keys"], obj["NS.objects"], strict=True)
        return old[int(next(v for k,v in pairs if old[int(k)]==name))]
    entry = field(old[int(left["$top"]["root"])], plan.key)
    refs = field(entry, "rules")["NS.objects"]
    refs.append(plistlib.UID(len(new)-1))
    old.extend(new[end:])
    require(left == right, "unexpected_change")
    rule = {k: new[int(v)] if int(v) else None for k,v in new[-1].items()}
    ev = plan.evidence
    path_ok=(local_path and plan.key==ev.path and ev.path.startswith("/opt/homebrew/Cellar/")
             and rule["type"]==3 and rule["action"]==1 and permanent(rule))
    require((prior(rule) or path_ok) and rule["key"] == plan.key and rule["path"] == ev.path
            and rule["endpointAddr"] == ev.host and rule["endpointPort"] == ev.port
            and rule["scope"] == 1 and rule.get("protocol") is None
            and rule["$class"]["$classname"] == "Rule"
            and str(uuid.UUID(rule["uuid"])) == rule["uuid"].lower(), "bad_grant")
    require(sum(r["uuid"]==rule["uuid"] for r in decode(after))==1, "duplicate_grant")
    return rule["uuid"]
