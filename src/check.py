"""On-demand, read-only app history. Never save OS messages or user paths."""
from collections import Counter
import json
from pathlib import Path
import re
import subprocess
import time
import unicodedata

import attribution
import discovery
import eligibility
import events
import notice
import permits
import review
from common import Problem, digest, emit


def key(name):
    return re.sub(r"[ ._-]", "",unicodedata.normalize("NFC",name).casefold().removesuffix(".app"))


def matches(path,name):
    root=discovery.bundle(path)
    names=[Path(path).stem if path.endswith(".app") else Path(path).name,notice.app_title(path,False)]
    if root:
        names.append(root.stem)
    return any(key(n)==key(name) for n in names if n)


def read(hours):
    if not 1<=hours<=24:
        raise Problem("invalid_window")
    try:
        result=subprocess.run(["/usr/bin/log","show","--last",f"{hours}h","--style","ndjson",
            "--predicate",'subsystem == "com.objective-see.lulu" AND eventMessage BEGINSWITH "blocked "'],
            capture_output=True,stdin=subprocess.DEVNULL,timeout=35,env={"LC_ALL":"C"})
    except subprocess.TimeoutExpired:
        raise Problem("log_timeout") from None
    if result.returncode or result.stderr.strip():
        raise Problem("log_denied_or_failed")
    return result.stdout


def report(query,hours,raw,rules):
    now=time.time()
    parsed=events.parse(raw,now)
    keys={e.key:e for e in parsed if now-hours*3600<=e.at<=now}
    paths={r["path"] for r in rules if matches(r["path"],query)}
    targets=Counter()
    package_count=0
    signals=Counter()
    observed=set()
    helpers=set()
    last=0
    for line in raw.splitlines():
        item=json.loads(line)
        match=events.MESSAGE.fullmatch(item.get("eventMessage",""))
        if not match or not matches(match[1],query):
            continue
        path=match[1]
        event=keys.pop(digest(f"{item['bootUUID']}:{item['machTimestamp']}:{digest(path)}"),None)
        if not event:
            continue
        paths.add(path)
        rule=events.RULE.fullmatch(match[3])
        target=notice.destination(match[2],rule,False)
        if event.signal=="numeric":
            hint=notice.package_hint(path,match[2],match[3],event.at,rules)
            if hint:
                package_count+=1
                target=f"{hint} 패키지 저장소 추정 · 동시 생성 규칙 기준 · 포트 443"
        targets[target]+=1
        signals[event.signal]+=1
        last=max(last,event.at)
        if rule and events.consistent(notice.display_peer(match[2]),rule[2],rule[3]):
            observed.add((rule[1],rule[2],rule[3]))
        if attribution.safe_name(event.name):
            helpers.add(event.name)
    exact=Counter()
    related=[]
    rule_paths=permits.with_aliases(rules,paths)
    active=Counter()
    for r in rules:
        if r.get("isDisabled") or not eligibility.permanent(r):
            continue
        addr=(r["path"],r["endpointAddr"],r["endpointPort"])
        verdict="allow" if r["action"] else "deny"
        if r["path"] in rule_paths or addr in observed:
            active[verdict]+=1
            related.append(r)
        if addr in observed:
            exact[verdict]+=1
    sigs=[]
    names=set()
    categories=set()
    for path in sorted(paths)[:8]:
        if path.startswith("/") and Path(path).exists():
            # Current signature is a clue, never retroactive proof of identity.
            data=discovery.inspect(path,now)
            sigs.append(data["signature"])
            if data["kind"] not in ("unknown","utility"):
                categories.add(discovery.KINDS[data["kind"]])
            if data["display"]:
                names.add(data["display"])
    signature=sigs[0] if len(set(sigs))==1 and len(sigs)==len(paths) else "unknown"
    app=next(iter(names)) if len(names)==1 else query
    last_at=time.strftime("%Y-%m-%d %H:%M:%S %z",time.localtime(last)) if last else None
    count=sum(signals.values())
    summary=(f"{app} · 최근 {hours}시간 차단 {count}회 · 마지막 {last_at}" if count else
             f"{app} · 최근 {hours}시간 보존 로그에서 차단을 찾지 못했습니다. 연결 성공 여부는 알 수 없습니다.")
    if len(paths)>1:
        summary+=f" · 일치한 실행 경로 {len(paths)}개"
    evidence=notice.advice(set(signals),signature) if count else []
    if count and package_count==count:
        evidence[0]="패키지 설치나 업데이트가 실패할 수 있습니다. 어떤 스크립트가 요청했는지는 확인되지 않았습니다."
    import history_scope
    context=[]
    for path in sorted(paths)[:16]:
        item=history_scope.inspect(path)
        if item and item not in context:
            context.append(item)
    lines=[summary,*evidence,*("이전 점검 · "+history_scope.description(x) for x in context)]
    if categories:
        lines.append("앱 분류 · "+", ".join(sorted(categories)))
    if helpers:
        lines.append("실행 파일 · " + ", ".join(sorted(helpers)[:6]))
    lines.extend(f"{target} · {n}회" for target,n in targets.most_common(6))
    lines.append(f"현재 관련 상시 규칙 · 허용 {active['allow']}건, 차단 {active['deny']}건")
    permits_now=permits.summarize(related)
    if permits_now["permits"]:
        lines.extend(permits.lines(permits_now))
    if observed:
        lines.append(f"기록과 경로·주소·포트가 같은 현재 규칙 · 허용 {exact['allow']}건, 차단 {exact['deny']}건")
    if count:
        lines.append("과거 차단 기록입니다. 현재 연결 성공 여부는 확인되지 않았습니다.")
    return dict(folder_evidence=context,permit_scopes=permits_now["scopes"],permit_findings=permits_now["findings"],hours=hours,blocks=count,last=last_at,signals=dict(signals),current_rules=dict(active),
                exact_rules=dict(exact),signature_now=signature,helpers=sorted(helpers)[:8],summary=lines)


def command(args):
    if not attribution.safe_name(args.app) or not key(args.app):
        raise Problem("invalid_app_name")
    raw=read(args.hours)
    try:
        rules=eligibility.decode(review.ARCHIVE.read_bytes())
    except Exception:
        raise Problem("rules_unreadable") from None
    result=report(args.app,args.hours,raw,rules)
    if args.json:
        emit(kind="block_check",**result)
    else:
        print("\n".join(result["summary"]))
