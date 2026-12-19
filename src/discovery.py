"""Read-only, short-lived evidence for owner explanations, independent of rule eligibility."""
import ipaddress
import json
import os
from pathlib import Path
import plistlib
import re
import stat
import subprocess
import sys
import time

from attribution import safe_name

# Both models have a closed vocabulary. Only the on-device model sees names.
KINDS = {
    "browser":"웹 브라우저", "chat":"메신저", "mail":"메일", "video":"영상 도구",
    "audio":"오디오 도구", "photo":"사진 도구", "game":"게임", "developer":"개발 도구",
    "storage":"파일 저장·공유", "backup":"백업 도구", "network":"네트워크 도구",
    "tunnel":"터널 연결 도구", "security":"보안 도구", "editor":"문서 편집",
    "meeting":"화상 회의", "assistant":"AI 도구", "finance":"금융", "office":"업무 도구",
    "updater":"업데이트 도구", "system":"시스템 도구", "runtime":"공유 실행 환경",
    "utility":"유틸리티", "unknown":"유형 미확인"
}
CATEGORIES = {"developer-tools":"developer","productivity":"office","business":"office",
              "photography":"photo","video":"video","music":"audio","finance":"finance",
              "utilities":"utility","games":"game"}
HINTS = {
    "update": {"updates","update","updater","appcast","upgrade","patches"},
    "login": {"login","oauth","auth","signin","accounts","sso"},
    "sync": {"sync","backup","backups","replication"},
    "download": {"download","downloads","packages","registry","cdn","assets"},
    "tunnel": {"tunnel","tunnels","relay","tunneling"},
    "messaging": {"chat","messages","push","notifications"},
    "api": {"api","graphql","rpc"},
}
COMPONENTS=("main","helper","standalone","shared","unknown")
SIGNATURES=("verified","adhoc","unknown")
NETWORKS=("local","public_ip","domain","mixed","unknown")
HINT_CODES=(*HINTS,"mixed","unknown")
SOURCES=("bundle","name","local_ai","unknown")
ENV={"PATH":"/usr/bin:/bin:/usr/sbin:/sbin","LC_ALL":"C"}


def command(*args):
    try:
        r=subprocess.run(args,stdin=subprocess.DEVNULL,capture_output=True,timeout=2,
                         env=ENV,cwd="/")
        if r.returncode==0:
            return (r.stdout+r.stderr).decode(errors="replace")
    except (OSError,subprocess.TimeoutExpired):
        pass
    return ""


def bundle(path):
    if ".app/Contents/" in path:
        return Path(path.split(".app/Contents/",1)[0]+".app")
    if path.endswith(".app"):
        return Path(path)
    return None


def metadata(root,at,*,extra=()):
    if not root:
        return {}
    path=root/"Contents/Info.plist"
    try:
        s=path.lstat()
        if (not stat.S_ISREG(s.st_mode) or s.st_size>1024*1024 or s.st_mtime>at
                or path.resolve()!=path):
            return {}
        data=plistlib.loads(path.read_bytes())
        return {k:data[k] for k in ("CFBundleDisplayName","CFBundleName","CFBundleExecutable",
                    "LSApplicationCategoryType",*extra) if isinstance(data.get(k),str)}
    except (OSError,ValueError,TypeError,AttributeError,OverflowError,RecursionError,RuntimeError):
        return {}


def signer(path):
    meta=command("/usr/bin/codesign","-dvv",path)
    if "Signature=adhoc" in meta:
        return "adhoc",None
    match=re.search(r"^Identifier=([a-zA-Z0-9_.-]{1,100})$",meta,re.M)
    if match and command("/usr/bin/codesign","--verify","--strict","--verbose=2",
                         "-R=anchor apple generic",path):
        return "verified",match[1]
    return "unknown",None


def parent_hint(path,at):
    # LuLu names an executable without its PID. A process snapshot is only a
    # hint when exactly one still-running process predates this event.
    table={}
    for line in command("/bin/ps","-axww","-o","pid=,ppid=,lstart=,comm=").splitlines():
        fields=line.split(None,7)
        if len(fields)!=8 or not fields[7].startswith("/"):
            continue
        try:
            started=time.mktime(time.strptime(" ".join(fields[2:7]),"%a %b %d %H:%M:%S %Y"))
        except (OverflowError,ValueError):
            continue
        if started<=at:
            table[fields[0]]=(fields[1],fields[7])
    hits=[ppid for ppid,exe in table.values() if exe==path]
    if len(hits)!=1:
        return None
    for _ in range(4):
        if hits[0] not in table or hits[0]=="1":
            break
        ppid,exe=table[hits[0]]
        root=bundle(exe)
        if root and safe_name(root.stem):
            return root.stem
        hits=[ppid]
    return None


def inspect(path,at):
    root=bundle(path)
    data=metadata(root,at)
    named=next((data[k] for k in ("CFBundleDisplayName","CFBundleName")
                if safe_name(data.get(k))),None)
    category=data.get("LSApplicationCategoryType","").removeprefix("public.app-category.")
    kind=CATEGORIES.get(category,"game" if category.endswith("-games") else "unknown")
    component="standalone"
    if root:
        component="main" if path==str(root) or Path(path).name==data.get("CFBundleExecutable") else "helper"
    elif re.fullmatch(r"(?:node(?:_repl)?|python[0-9.]*|ruby|java|perl|bun|deno)",Path(path).name.lower()):
        component="shared"
    signature,identifier="unknown",None
    parent=None
    try:
        st=os.lstat(path)
        if (os.path.isabs(path) and os.path.realpath(path)==path and st.st_mtime<=at
                and (stat.S_ISREG(st.st_mode) or (root and stat.S_ISDIR(st.st_mode)))):
            signature,identifier=signer(path)
            if not root:
                parent=parent_hint(path,at)
    except OSError:
        pass
    return dict(kind=kind,component=component,signature=signature,identifier=identifier,
                display=named,parent=parent)


def network(host):
    try:
        literal=ipaddress.ip_address(host.strip("[]"))
        return ("public_ip" if literal.is_global else "local","unknown")
    except ValueError:
        pass
    if not re.fullmatch(r"(?:[a-z0-9-]+[.])+[a-z]{2,63}",host.lower()):
        return "unknown","unknown"
    labels=host.lower().split(".")[:-2]
    hits={k for k,values in HINTS.items() if values.intersection(labels)}
    return "domain",single(hits)


def single(values):
    valid=set(values)-{"unknown"}
    return next(iter(valid)) if len(valid)==1 else ("mixed" if valid else "unknown")


def on_device(data):
    import triage
    binary=Path(sys.argv[0]).absolute().parent.parent/"MacOS/luluctl"
    if not binary.is_file() or not triage.settings()["apple"]:
        return "unknown"
    answer=triage.run([binary,"_identify"],json.dumps(data,ensure_ascii=False),9)
    return answer if answer in KINDS else "unknown"


def classify(info,local,peers,*,local_ai=True):
    # Description metadata never goes to the remote reviewer or rule coordinator.
    kind=local["kind"]
    source="bundle" if kind!="unknown" else "unknown"
    component=local["component"]
    app=local["display"] or info.get("app")
    exe=info.get("executable")
    parent=local["parent"]
    hint=single(h for _,h in peers)
    net=single(n for n,_ in peers)
    tokens=set(re.findall("[a-z]+",re.sub(r"([a-z])([A-Z])",r"\1 \2",exe or "").lower()))
    if component=="shared" and not parent:
        kind,source="runtime","name"
    elif tokens.intersection({"updater","update","tunnel","backup"}) and kind=="unknown":
        kind="tunnel" if "tunnel" in tokens else ("backup" if "backup" in tokens else "updater")
        source="name"
    elif local_ai and kind in ("unknown","utility","office") and (app or exe):
        fields={"app":app,"executable":exe,"possible_parent":parent,"identifier":local["identifier"]}
        guess=on_device({k:v for k,v in fields.items() if safe_name(v)})
        if guess not in ("unknown","utility") and guess in KINDS:
            kind,source=guess,"local_ai"
    return dict(kind=kind,source=source,component=component,signature=local["signature"],
                network=net,hint=hint,parent=parent,display=local["display"])


FIELDS={"kind":KINDS,"source":SOURCES,"component":COMPONENTS,
        "signature":SIGNATURES,"network":NETWORKS,"hint":HINT_CODES}


def codes(context):
    # This is the only additional data allowed through the external model boundary.
    return " ".join(k+"="+context[k] for k in FIELDS) if valid(context) else ""


def valid(ctx):
    return isinstance(ctx,dict) and all(isinstance(ctx.get(k),str) and ctx[k] in opts
                                        for k,opts in FIELDS.items())


def lines(context,app):
    if not valid(context):
        return []
    out=[]
    display=context.get("display")
    parent=context.get("parent")
    if safe_name(display) and display!=app:
        out.append(f"앱에 표시된 이름 · {display}")
    if safe_name(parent):
        out.append(f"실행한 앱 후보 · {parent} (실행 중인 프로세스 기준)")
    facts=[]
    if context["kind"]!="unknown":
        basis={"bundle":"앱 분류","local_ai":"Mac에서 추정","name":"파일명에서 추정"}
        facts.append(KINDS[context["kind"]]+" ("+basis.get(context["source"],"추정")+")")
    if context["component"]=="helper":
        facts.append("앱 내부 보조 프로그램")
    if context["signature"]=="verified":
        facts.append("코드 서명 확인")
    if facts:
        out.append(" · ".join(facts))
    return out
