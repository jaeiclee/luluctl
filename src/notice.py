"""Ephemeral evidence for a single owner question. Never store addresses."""
from collections import Counter
import ipaddress
import json
import math
from pathlib import Path
import plistlib
import re
import time
import discovery

from common import digest, label, Problem
import events
import attribution

SERVICES = {
    "firebaselogging-pa.googleapis.com": "Firebase 로그 수집",
    "firebase-settings.crashlytics.com": "Crashlytics 오류 보고 설정",
    "app-measurement.com": "앱 사용 통계",
    "firebaseinstallations.googleapis.com": "Firebase 앱 설치 식별",
    "firebaseremoteconfig.googleapis.com": "Firebase 원격 설정",
    "api.openai.com": "OpenAI API",
    "chatgpt.com": "ChatGPT 웹 서비스",
    "api.github.com": "GitHub API",
    "github.com": "GitHub",
    "registry.npmjs.org": "npm 패키지 저장소",
    "pypi.org": "Python 패키지 저장소",
}
# Public display labels only. Keep these out of rule and offer selection.
PUBLIC = {
    "raw.githubusercontent.com": ("GitHub 파일 다운로드", "저장소의 개별 파일을 불러오지 못할 수 있습니다."),
    "apis.roblox.com": ("Roblox API", "Studio나 연결 도구가 Roblox 서비스에 요청을 보내지 못할 수 있습니다."),
    "create.roblox.com": ("Roblox 제작자 페이지", "제작자 페이지가 열리지 않을 수 있습니다."),
    "prod.docsiteassets.roblox.com": ("Roblox 문서 리소스", "문서의 이미지나 화면 일부가 비어 보일 수 있습니다."),
    "setup.rbxcdn.com": ("Roblox 설치 파일", "설치나 업데이트가 중단될 수 있습니다."),
    "clientsettingscdn.roblox.com": ("Roblox 클라이언트 설정", "시작할 때 최신 설정을 불러오지 못할 수 있습니다."),
    "sentry-relay.rbxinfra.com": ("Roblox Sentry 중계", "오류 보고가 전달되지 않을 수 있습니다."),
    "accounts.google.com": ("Google 로그인", "계정 연결이나 인증 화면이 열리지 않을 수 있습니다."),
    "update.googleapis.com": ("Google 업데이트", "업데이트 확인이 지연될 수 있습니다."),
    "www.googleapis.com": ("Google API", "Google 연동 요청이 실패할 수 있습니다."),
    "bag.itunes.apple.com": ("Apple 스토어 설정", "스토어 연동 설정을 불러오지 못할 수 있습니다."),
    "gs.apple.com": ("Apple 기기 소프트웨어 서명", "기기 소프트웨어 검증에 영향을 줄 수 있습니다."),
}
HINTS = {"update":"업데이트", "login":"로그인", "sync":"동기화", "download":"파일 내려받기",
         "tunnel":"중계", "messaging":"메시지", "api":"API 요청"}
CATEGORY = {"system":"시스템 프로세스","application":"앱","runtime":"실행 환경","other":"프로그램"}


def display_peer(peer):
    # NWHostEndpoint also prints IPv6 as address.port. Normalize for display
    # only. Never turn a bare IPv6 segment into a guessed service port.
    if peer.count(":")<2 or peer.startswith("["):
        return peer
    address,sep,port=peer.rpartition(".")
    if sep and re.fullmatch("[1-9][0-9]{0,4}",port) and int(port)<=65535:
        try:
            return f"[{ipaddress.IPv6Address(address)}]:{port}"
        except ValueError:
            pass
    return ""


def destination(peer, rule, local):
    peer=display_peer(peer)
    host, _, port = peer.rpartition(":")
    if rule and events.consistent(peer, rule[2], rule[3]):
        host = rule[2]
    if not re.fullmatch("[1-9][0-9]{0,4}",port) or int(port)>65535:
        return "주소·포트 미확인"
    host = host.lower()
    if port in ("53","853","5353") and host in (*PUBLIC,*SERVICES):
        label = "기기 검색" if port=="5353" else "주소 조회"
        return f"{label} 추정 · `{host}:{port}`"
    if host in PUBLIC:
        return f"{PUBLIC[host][0]} · `{host}:{port}`"
    if host in SERVICES:
        return f"{SERVICES[host]} · `{host}:{port}`"
    if re.fullmatch(r"o[0-9]+[.]ingest(?:[.][a-z]{2})?[.]sentry[.]io", host):
        return f"Sentry 오류 수집 · `*.sentry.io:{port}`"
    try:
        address = ipaddress.ip_address(host.strip("[]"))
        kind = "공인 IP" if address.is_global else "로컬 또는 특수 IP"
    except ValueError:
        # The named deny plus a globally routed peer is evidence for display
        # only. A name, TLS port or service hint alone cannot attest ownership.
        if (rule and rule[2]==host and rule[4]=="4" and port=="443"
                and events.consistent(peer,host,port)):
            import service_policy
            try:
                addr=ipaddress.ip_address(peer.rpartition(":")[0].strip("[]"))
            except ValueError:
                pass
            else:
                if addr.is_global and not addr.is_multicast and service_policy.host_ok(host):
                    return f"LuLu 차단 규칙과 공인 IP 확인 · `{host}:443`"
        kind = "주소를 확인할 근거 부족"
    if local and re.fullmatch(r"[a-z0-9.\[\]:_-]{1,253}",host) and not re.search(
            r"token|secret|xox.|sk-|[a-z0-9_-]{24}",host):
        return f"용도 미확인 · `{host}:{port}`"
    if port in ("53","853","5353"):
        protocol = {"53":"DNS", "853":"암호화 DNS", "5353":"로컬 서비스 검색"}[port]
        return f"{kind} · 포트 {port} · {protocol} 추정"
    hint = HINTS.get(discovery.network(host)[1])
    if hint:
        return f"비공개 도메인 · 포트 {port} · {hint} 추정"
    return f"{kind} · 포트 {port} · 용도 미확인"


def runtime_title(path):
    if Path(path).name=="node":
        return "Node.js"
    return None


def package_hint(path,peer,detail,at,rules=None):
    """Correlate a first IP-only event for display. Never supply a grant endpoint."""
    import eligibility,review
    if detail!="(null)":
        return None
    addr,_,port=display_peer(peer).rpartition(":")
    try:
        if port!="443" or not ipaddress.ip_address(addr.strip("[]")).is_global:
            return None
        if rules is None:
            rules=eligibility.decode(review.ARCHIVE.read_bytes())
        candidates=[r for r in rules if r.get("path")==path and r.get("endpointPort")==port
                    and r.get("type")==4 and r["action"]==0 and eligibility.permanent(r)
                    and abs(r["creation"]["NS.time"]+eligibility.APPLE_EPOCH-at)<=1]
        if len(candidates)==1:
            host=candidates[0]["endpointAddr"]
            if host in ("registry.npmjs.org","pypi.org","files.pythonhosted.org"):
                return "npm" if host=="registry.npmjs.org" else "Python"
    except (KeyError,TypeError,ValueError,OSError,Problem,plistlib.InvalidFileException):
        pass
    return None


def app_title(path, local):
    if title:=runtime_title(path):
        return title
    # Never interpolate an untrusted path or executable into Slack markup.
    if path.startswith(("/Applications/","/System/Applications/")) and ".app/" in path:
        path = path.split(".app/",1)[0]+".app"
    elif not local and not path.startswith(("/Applications/", "/System/", "/usr/", "/opt/homebrew/")):
        return None
    name = label(path)
    if not attribution.safe_name(name):
        return None
    return "카카오톡" if name == "KakaoTalk.app" else name.removesuffix(".app")


def describe(row, local=False, *, snapshot=None, discover=False, owner_retry=False):
    # Reconstruct only the original incident from the bounded OS window.
    # A path and a timestamp alone cannot identify the first reviewed block.
    fallback = dict(app=CATEGORY[row["category"]], targets=[], matched="근거 재확인 불가",
                    verified=False, coverage=0)
    try:
        age = time.time()-row["first"]
        limit = 900 if local or owner_retry else 120
        if age > limit:
            return fallback
        raw = snapshot if snapshot is not None else events.snapshot(min(limit,max(5,math.ceil(age)+4)))
        candidates = [e for e in events.parse(raw,time.time()) if e.app==row["app"]
                      and row["first"]<=e.at<=row["last"]]
        first = next((e for e in candidates if digest("incident:"+e.key)==row["id"]),None)
        if not first or first.at != row["first"]:
            return fallback
        if len(candidates) != row["total"]:
            candidates = [first]
        import routing
        verified = routing.confirm_manual(candidates)
        keys = {e.key for e in candidates}
        signals = {e.signal for e in candidates}
        targets = Counter()
        kinds = set()
        source = None
        services = Counter()
        initial = None
        peers=set()
        wrapper_rules=set()
        path=None
        for line in raw.splitlines():
            item = json.loads(line)
            msg = events.MESSAGE.fullmatch(item.get("eventMessage",""))
            if not msg or digest(msg[1])!=row["app"]:
                continue
            key = digest(f"{item['bootUUID']}:{item['machTimestamp']}:{row['app']}")
            if key not in keys:
                continue
            keys.remove(key)
            rule = events.RULE.fullmatch(msg[3])
            kinds.add(rule[4] if rule else None)
            if source is None:
                path=msg[1]
                source=attribution.identify(path,app_title(path,local))
            if rule and path.endswith(".app") and "/Wrapper/" in path:
                wrapper_rules.add((rule[1],rule[2],rule[3],int(rule[4])))
            if discover:
                peer=display_peer(msg[2])
                host=peer.rpartition(":")[0]
                if rule and events.consistent(peer,rule[2],rule[3]):
                    host=rule[2]
                peers.add(discovery.network(host))
            target=destination(msg[2],rule,local)
            if key==first.key:
                initial=target
                if first.signal=="numeric" and row["total"]==1:
                    hint=package_hint(msg[1],msg[2],msg[3],first.at)
                    if hint:
                        source["package_hint"]=hint
            targets[target]+=1
            for host in (*SERVICES, *PUBLIC):
                if f"`{host}:" in target:
                    services[host]+=1
        if keys:
            return fallback
        confirmed = len(verified) == row["total"] and all(e.manual for e in verified)
        reason = ("기존 사용자 차단 규칙 일치" if confirmed else
                  "사용자 차단 기록 · 현재 규칙과 일치 여부 미확인" if kinds=={"3"} else
                  "LuLu 자동 생성 차단" if kinds=={"4"} else
                  "자동 차단 규칙 일치 기록 포함" if kinds=={"4",None} else "적용 규칙 미확인")
        ordered=[(initial,targets.pop(initial)),*targets.most_common()]
        if wrapper_rules and not source.get("role"):
            resolved=attribution.wrapper_name(path,wrapper_rules)
            if resolved:
                source.update(app=resolved[0],executable=resolved[1])
        if discover and not source.get("role"):
            source["context"]=discovery.classify(source,discovery.inspect(path,first.at),peers,local_ai=discover!="metadata")
        import history_scope
        context=history_scope.inspect(path,first.at)
        if context:
            source["folder_evidence"]=context
        return dict(**source,targets=ordered,services=list(services),matched=reason,signals=signals,
                    verified=confirmed,manual_complete=confirmed,coverage=len(candidates))
    except (Problem,ValueError,KeyError,TypeError,OSError):
        return fallback


def advice(signals,signature,*,offer=False):
    if signals and signals <= {"diagnostic","reporting"}:
        action="오류 보고·사용 통계용 서비스입니다. 주 기능이 정상이라면 차단 유지를 권합니다."
    elif "functional" in signals or "dns" in signals:
        action="주소 조회나 서비스 이용에 영향을 줄 수 있습니다." if "dns" in signals else "로그인·API·다운로드 등 앱 기능에 쓰일 수 있습니다."
        action+=(" 직접 시작한 작업이 멈췄다면 표시된 연결만 허용하세요." if offer
                 else " 작업이 멈췄다면 해당 서비스와 차단 시각을 대조하세요.")
        if signals.intersection({"diagnostic","reporting","suspected"}):
            action+=" 진단·통계 후보도 섞여 있어 일괄 허용은 권하지 않습니다."
    elif signals.intersection({"suspected","diagnostic","reporting"}):
        action="진단·통계 후보가 포함돼 있습니다. 다른 연결의 용도까지 확인되지는 않았습니다."
    else:
        action="필수 연결이라는 근거가 부족합니다. 직접 시작한 작업과 무관하다면 차단을 유지하세요."
    trust={"verified":"현재 코드 서명 확인 · 안전성은 별도 확인 필요",
           "adhoc":"임시 서명 · 배포자 미확인"}.get(signature,"서명과 배포자를 확인하지 못했습니다.")
    return [action,trust]


def render(row,info,*,endpoint=None,analysis=None,restoring=False):
    begin,end=[time.strftime("%H:%M:%S",time.localtime(row[k])) for k in ("first","last")]
    period=begin if begin==end else f"{begin}–{end}"
    name=info["app"]
    executable=info.get("executable")
    origin=f"*{name}*"
    if executable and executable.removesuffix(".app")!=name:
        origin+=f" · 실행 파일 `{executable}`"
    if endpoint:
        origin+=f" → `{endpoint}`"
    context=info.get("context")
    details=discovery.lines(context,name)
    purpose=attribution.explanation(info,endpoint.rpartition(":")[0] if endpoint else None)
    services = [endpoint.rpartition(":")[0]] if endpoint else info.get("services", [])
    dns_only=info.get("signals")=={"dns"} or bool(endpoint and endpoint.rpartition(":")[2] in ("53","853","5353"))
    if dns_only:
        services=[]
        purpose=["기기 검색용 포트입니다." if endpoint and endpoint.endswith(":5353") else
                 "주소를 찾는 단계의 연결일 수 있습니다. 웹 서비스 연결은 별도로 확인해야 합니다."]
    impacts = [PUBLIC[host][1] for host in services if host in PUBLIC]
    if impacts and not info.get("role"):
        purpose = ["*예상 영향* · " + " ".join(impacts[:2])]
    elif len(services) == 1 and services[0] in attribution.IMPACTS and not info.get("role"):
        purpose = attribution.explanation(info, services[0])
    elif not dns_only and not info.get("role") and not services and info.get("targets"):
        if executable == "com.apple.dt.ExternalModelService.xpc" and name == "Xcode":
            purpose = ["*예상 영향* · Xcode 외부 모델 연동이 응답하지 않을 수 있습니다. 어떤 모델인지는 확인되지 않았습니다."]
        elif all("DNS 추정" in t or "로컬 서비스 검색 추정" in t for t,_ in info["targets"]):
            purpose = ["주소 조회나 주변 기기 검색이 지연될 수 있습니다."]
        elif purpose[0].startswith("이 기록만으로"):
            purpose = []
    # Do not replace stronger local evidence with a generic model disclaimer.
    if analysis and not re.search(r"알 수 없|확인되지 않|확인할 수 없|정체가|어떤 기능|연결이 필요한 기능|기능이 실패하는지", analysis):
        if not info.get("role") and not services and purpose and purpose[0].startswith("이 기록만으로"):
            purpose=[]
        purpose.append("*연결 분석* · "+analysis)
    hint=info.get("package_hint") if not endpoint else None
    if hint in ("npm","Python"):
        purpose=[f"*{hint} 패키지 조회·다운로드로 추정* · 같은 시각에 생성된 자동 차단 규칙과 대조했습니다.",
                 "패키지 설치나 업데이트가 실패할 수 있습니다. 실제 요청한 스크립트와 주소는 확인되지 않았습니다."]
    if info.get("signals") and not analysis:
        if purpose and purpose[0].startswith("이 기록만으로"):
            purpose=[]
        signature=(context or {}).get("signature","unknown")
        if info.get("adhoc"):
            signature="adhoc"
        single=bool(endpoint) and len(info["targets"])==1
        recommendation=advice(info["signals"],signature,offer=single and not restoring)
        if (not endpoint and signature=="adhoc" and info["signals"]<={"numeric","unknown"}
                and re.fullmatch(r"(?i:python[0-9.]*|ruby|node|deno|bun|perl)",info.get("app",""))):
            recommendation[0]="어떤 스크립트가 요청했는지는 LuLu 기록에 없습니다. 이 실행 파일에 허용한 주소는 다른 스크립트도 쓸 수 있습니다."
        if hint:
            recommendation[0]="설치 작업이 멈췄다면 해당 저장소만 확인하세요. IP 전체 허용은 권하지 않습니다."
        if single and restoring:
            recommendation[0]="이전에 허용한 기능이 멈췄다면 기존 허용을 복구하세요."
        elif single and re.fullmatch(r"[0-9.]+:[0-9]+",endpoint):
            recommendation.pop(0)
        if signature=="verified":
            details=[s.replace(" · 코드 서명 확인","") for s in details if s!="코드 서명 확인"]
        purpose.extend(recommendation)
    history=info.get("folder_evidence")
    if history:
        import history_scope
        details.insert(0,"*이전 점검* · "+history_scope.description(history))
        if history["state"]!="known":
            purpose=[line for line in purpose if "허용하세요" not in line and "복구하세요" not in line]
    lines=[origin,*details,*purpose]
    lines.append(f"{period} · {row['total']}회 차단 · {info['matched']}")
    if info["coverage"]<row["total"]:
        lines.append("일부 기록만 확인됨" if info["coverage"] else "목적지를 다시 확인할 수 없습니다.")
    if endpoint and len(info.get("targets",[]))>1:
        lines.append("다른 연결도 포함된 기록입니다. 선택은 위 주소·포트 한 곳에만 적용됩니다.")
    if not endpoint:
        for i,(target,count) in enumerate(info["targets"][:5]):
            prefix="첫 연결 · " if i==0 and len(info["targets"])>1 else ""
            lines.append(f"• {prefix}{target} · {count}회")
        if len(info["targets"])>5:
            lines.append(f"그 외 {len(info['targets'])-5}개 대상")
    return lines


def safe_identifier(value):
    return (re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]+", value)
            and not re.search(r"(?i)token|secret|xox.|sk-|[a-z0-9_-]{32}", value))
