"""Owner opt-in. Only the active Codex user message can supply local context."""
from datetime import datetime
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

from common import Problem,digest
from eligibility import require

TAIL=4*1024*1024
TTL=1800
UUID=r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}"
GOALS={
    "test":"test live web connectivity or behavior",
    "research":"research or compare public information",
    "retrieve":"retrieve or process a requested resource",
    "validate":"verify a resource or check its contents",
}


def enabled():
    import tasks
    p=tasks.location("task-instructions")
    try:
        s=p.lstat()
    except FileNotFoundError:
        return False
    require(stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and s.st_nlink==1
            and not s.st_mode&0o077 and s.st_size==2,"unsafe_instruction_setting")
    value=p.read_bytes()
    require(value in (b"1\n",b"0\n"),"invalid_instruction_setting")
    return value==b"1\n"


def held_session(pid,key):
    # A client cannot request a filename. Only accept a session held open by
    # the independently verified signed agent ancestor of this socket peer.
    require(re.fullmatch("[a-f0-9]{32}",key or ""),"no_thread")
    root=Path.home()/".codex/sessions"
    found=set()
    out=subprocess.check_output(["/usr/sbin/lsof","-nP","-a","-p",str(pid),"-F0n"],
                                stderr=subprocess.DEVNULL,env={"LC_ALL":"C"},timeout=2)
    for field in out.split(b"\0"):
        if not field.startswith(b"n/"):
            continue
        path=Path(os.fsdecode(field[1:]))
        if not path.is_relative_to(root):
            continue
        match=re.fullmatch(r"\d{4}/\d\d/\d\d/rollout-[0-9T:-]+-("+UUID+r")\.jsonl",str(path.relative_to(root)))
        if match and digest(match[1])==key and path.resolve(strict=True)==path:
            found.add((path,match[1]))
    require(len(found)==1,"ambiguous_thread")
    return found.pop()


def active(path,thread,begin):
    # Read a bounded tail. Only deserialize lifecycle markers and UserMessage
    # items. Never fall back to a previous turn, a tool result or a summary.
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        st=os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and st.st_nlink==1
                and not st.st_mode&0o022,"unsafe_thread")
        header=json.loads(f.readline(65536))
        require(header["type"]=="session_meta" and header["payload"]["id"]==thread,"wrong_thread")
        if st.st_size>TAIL:
            f.seek(st.st_size-TAIL)
            f.readline(TAIL)
        data=f.read(TAIL)
    require(data.endswith(b"\n"),"partial_thread")
    turn=None
    messages=[]
    for line in data.splitlines():
        if b'"type":"event_msg"' not in line[:140]:
            continue
        if not any(marker in line[:400] for marker in (b'"task_started"',b'"task_complete"',
                b'"turn_aborted"',b'"UserMessage"',b'"task_aborted"')):
            continue
        event=json.loads(line)
        if event.get("type")!="event_msg":
            continue
        a=event["payload"]
        kind=a["type"]
        if kind=="task_started":
            turn=a["turn_id"]
            messages=[]
        elif kind in ("task_complete","turn_aborted","task_aborted"):
            turn=None
            messages=[]
        elif kind=="item_completed" and a["item"].get("type")=="UserMessage":
            if not turn:
                continue
            if a["turn_id"]!=turn or a["thread_id"]!=thread:
                raise Problem("wrong_turn")
            stamp=datetime.fromisoformat(event["timestamp"]).timestamp()
            content=a["item"]["content"]
            if not (stamp<=begin and 0<=time.time()-stamp<TTL and len(content)==1 and content[0]["type"]=="text"):
                raise Problem("incomplete_instruction")
            text=content[0]["text"]
            require(isinstance(text,str) and 0<len(text.strip())<=2400,"invalid_instruction")
            messages.append((a["item"]["id"],text))
    require(messages and len(messages)<=16 and sum(len(t) for _,t in messages)<=3600,"no_active_instruction")
    return [t for _,t in messages],digest(json.dumps((st.st_dev,st.st_ino,thread,turn,messages)))


def context(t):
    return active(*held_session(t.chain[-1][0],t.item.get("thread_key")),t.begin)


def classify(text,host,signal):
    import task_intent,triage
    binary=Path(sys.argv[0]).absolute().parent.parent/"MacOS/luluctl"
    require(signal in task_intent.signals() and binary.is_file(),"missing_local_model")
    # Don't submit secrets to any classifier. This pipe is exclusively local.
    require(not re.search(r"(?i)sk-[a-z0-9_-]{12}|xox[bap]-|bearer\s+\S+|://[^ /]+@|(?:password|token|api[_-]?key)\s*[:=]"," ".join(text)),
            "sensitive_instruction")
    # Explicit named sources constrain the local choice. Side questions never
    # introduce an additional destination. Raw user text stays on this device.
    named=set(re.findall(r"(?i)(?<![\w@.-])(?:[a-z0-9-]+[.])+[a-z]{2,63}(?![a-z0-9.-])",text[0].lower()))
    if named and host not in named:
        return "unclear"
    if any(re.search(r"(?i)오프라인|(?:외부|인터넷|네트워크|웹|접속|연결).{0,10}(?:금지|하지\s*마|쓰지\s*마)|"
                     r"중단해|취소해|그만해|\boffline\b|\b(?:no|without) (?:internet|network|web)\b",s) for s in text):
        return "unclear"
    # Isolate the web portion of compound tasks. Keep the full turn bound
    # for invalidation, including steering messages that never leave the Mac.
    web=re.compile(r"(?i)인터넷|웹|사이트|온라인|네트워크|서버|접속|다운로드|연결|주소|검색|크롤|"
                   r"https?://|\b(?:web(?:sites?)?|sites?|online|urls?|hosts?|download|fetch|browse|network|connect(?:ivity)?)\b")
    parts=re.split(r"(?<=[.!?。])\s+|\n+",text[0])
    related=[part for part in parts if web.search(part)]
    # Explicit restrictions in other clauses must not be discarded.
    constraints=re.compile(r"(?i)금지|취소|제한|하지\s*마|쓰지\s*마|대신|중단|바꿔|\b(?:only|never|stop|cancel|instead|avoid|except|don't)\b")
    request=" ".join(x for x in parts if not related or x in related or constraints.search(x))
    updates=[s for s in text[1:] if web.search(s) or constraints.search(s)]
    body=json.dumps(dict(original_request=request,updates=updates),ensure_ascii=False)
    goal=triage.run([binary,"_instruction"],body,6)
    return goal if goal in GOALS else "unclear"


ERRORS=(OSError,Problem,ValueError,KeyError,TypeError,IndexError,RecursionError,subprocess.SubprocessError)


def bind(t,host):
    p=t.item
    if p["identity"].split(":")[0]!="codex" or not enabled():
        return
    p["goal"]="unclear"
    try:
        text,p["instruction_id"]=context(t)
        p["goal"]=classify(text,host,p["signal"])
    except ERRORS:
        return


def recheck(t):
    p=t.item
    if p["identity"].split(":")[0]!="codex":
        return
    require(enabled()==("goal" in p),"instruction_setting_changed")
    if p.get("goal") in GOALS:
        require(context(t)[1]==p["instruction_id"],"instruction_changed")
