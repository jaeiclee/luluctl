"""Local permit inventory and display guidance. Does not simulate LuLu precedence."""
from collections import Counter, defaultdict
import ipaddress
import re

from common import Problem, digest, emit
import eligibility

SCOPES = {
    "folder": "폴더 단위",
    "app": "앱 전체",
    "domain": "도메인·포트",
    "public_ip": "공인 IP·포트",
    "local_ip": "내부·특수 IP와 포트",
    "host": "한 주소의 모든 포트",
    "port": "모든 주소의 한 포트",
    "pattern": "패턴·기타 범위",
}
KINDS = {
    "dns": ("주소 조회 추정", "주소 조회용 포트입니다. 이후 웹 연결은 별도 규칙을 따릅니다."),
    "discovery": ("기기 검색", "로컬 기기 검색에 쓰일 수 있습니다. 인터넷 접속과 구분해 검토하세요."),
    "web": ("웹 서비스 추정", "443번 포트만 대상으로 합니다. 다른 포트나 하위 도메인은 포함되지 않습니다."),
    "http": ("웹 연결", "80번 포트입니다. 암호화 여부는 확인되지 않았습니다."),
    "custom": ("개별 포트", "직접 사용 중인 서비스의 포트가 맞는지 확인하세요."),
}
FINDINGS = {
    "folder": "폴더에 들어올 다른 실행 파일까지 영향을 받을 수 있어 개별 앱 허용 가능성을 검토하세요.",
    "path": "경로 기반 전체 허용입니다. 실행 파일 교체 시 다시 검토하세요.",
    "exceptions": "전체 허용과 직접 설정한 차단이 공존합니다. 차단 예외를 보존하세요.",
    "overlap": "같은 경로의 전체 허용과 세부 허용이 겹칩니다. 적용 순서를 확인하기 전에는 유지하세요.",
    "override": "자동 차단 뒤에 동일 대상의 사용자 허용이 있습니다. 두 규칙을 한 쌍으로 보존하세요.",
    "conflict": "같은 대상에 허용과 차단이 함께 있습니다. 최근 판정을 확인하세요.",
    "duplicate": "범위가 같은 허용이 여러 개입니다. 생성 경위와 적용 순서를 확인하세요.",
    "address": "공인 IP는 바뀌거나 공유될 수 있습니다. 확인 가능한 도메인이 있는지 검토하세요.",
}


def address(host):
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return "domain" if isinstance(host,str) and re.fullmatch(
            r"(?:[a-zA-Z0-9_-]+[.])+[A-Za-z]{2,63}",host) else "pattern"
    return "public_ip" if ip.is_global and not ip.is_multicast else "local_ip"


def scope(rule):
    host,port = rule.get("endpointAddr"),rule.get("endpointPort")
    if rule["path"].endswith("/*"):
        return "folder"
    if (rule.get("isEndpointAddrRegex") or rule.get("scope")==2 or "*" in rule["path"]
            or not host or not port):
        return "pattern"
    if host=="*":
        return "app" if port=="*" else "port"
    if port=="*":
        return "host"
    return address(host)


def service(port):
    return {"53":"dns","853":"dns","5353":"discovery","443":"web","80":"http"}.get(port,"custom")


def grant_text(endpoint):
    host,_,port=endpoint.rpartition(":")
    kind=service(port)
    name,detail=KINDS[kind]
    if address(host)=="public_ip":
        return "이 IP·포트 허용", "공유되거나 바뀔 수 있는 공인 IP입니다. 도메인을 확인할 수 있을 때까지 차단 유지를 권합니다."
    if kind=="dns":
        return f"이 주소의 {port}번 허용",detail
    return "이 주소·포트 허용",f"{name} · {detail}"


def with_aliases(rules,paths):
    """An App Store deny can name the bundle ID instead of its executable."""
    identities={r.get("key") for r in rules if r["path"] in paths}
    return paths | {r["path"] for r in rules if r["path"]==r.get("key")
                    and r["path"] in identities and not r["path"].startswith(("/","*"))}


def summarize(rules):
    """Compare exact paths for duplicates. Flag manual exceptions by identity."""
    manual=set()
    scopes,services,flags=Counter(),Counter(),Counter()
    by_path=defaultdict(list)
    for rule in rules:
        if not eligibility.permanent(rule):
            continue
        identity=rule.get("key") or rule["path"]
        by_path[identity,rule["path"]].append(rule)
        if rule["action"]==0 and rule.get("type")==3:
            manual.add(identity)
        if not rule["action"]:
            continue
        kind=scope(rule)
        scopes[kind]+=1
        if kind in ("domain","public_ip","local_ip"):
            services[service(rule["endpointPort"])]+=1
    groups=defaultdict(set)
    for (identity,path),items in by_path.items():
        broad=any(r["action"] and scope(r)=="app" for r in items)
        found={"exceptions"} if broad and identity in manual else set()
        pairs=defaultdict(list)
        for rule in items:
            kind=scope(rule)
            if rule["action"]:
                if kind=="folder":
                    found.add("folder")
                if kind=="public_ip":
                    found.add("address")
                if broad and kind=="app" and str(identity).startswith("/"):
                    found.add("path")
                if broad and kind in ("domain","public_ip","local_ip","host","port"):
                    found.add("overlap")
            if kind in ("domain","public_ip","local_ip"):
                pairs[rule["endpointAddr"],rule["endpointPort"],rule.get("protocol") or 0].append(rule)
        for rows in pairs.values():
            actions=[(r.get("type"),r["action"]) for r in rows]
            if actions==[(4,0),(3,1)]:
                found.add("override")
            elif len({a for _,a in actions})>1:
                found.add("conflict")
            elif len(rows)>1 and all(r["action"] for r in rows):
                found.add("duplicate")
        if found:
            groups[digest(identity or path)].update(found)
    for values in groups.values():
        flags.update(values)
    return dict(permits=sum(scopes.values()),scopes=dict(scopes),services=dict(services),
                findings=dict(flags),groups={k:sorted(v) for k,v in sorted(groups.items())})


def lines(summary):
    counts=summary["scopes"]
    result=[f"상시 허용 {summary['permits']}건 · "+(" · ".join(
        f"{v} {counts[k]}건" for k,v in SCOPES.items() if k in counts) or "해당 없음")]
    if summary["services"]:
        result.append("주소·포트 지정 중 "+ " · ".join(
            f"{v[0]} {summary['services'][k]}건" for k,v in KINDS.items() if k in summary["services"]))
    for key,message in FINDINGS.items():
        n=summary["findings"].get(key,0)
        if n:
            result.append(f"{n}개 규칙 그룹 · {message}")
    return result


def audit(args):
    import review
    try:
        rules=eligibility.decode(review.ARCHIVE.read_bytes())
    except Exception:
        raise Problem("rules_unreadable") from None
    if args.app:
        import check,attribution
        if not attribution.safe_name(args.app) or not check.key(args.app):
            raise Problem("invalid_app_name")
        paths=with_aliases(rules,{r["path"] for r in rules if check.matches(r["path"],args.app)})
        rules=[r for r in rules if r["path"] in paths]
        if not rules:
            raise Problem("no_exact_match")
    result=summarize(rules)
    if args.json:
        emit(kind="permit_audit",**result)
    else:
        print("\n".join(lines(result)))
