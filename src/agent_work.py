"""Live macOS attribution. A process hint never substitutes for a LuLu verdict."""
import ctypes
from datetime import datetime
import hashlib
import os
from pathlib import Path
import re
import stat
import struct
import threading
import time

from common import Problem,digest
from eligibility import require
import events

# Match a verified Developer ID AND its executable identifier, never a basename.
AGENTS={"codex":"2DC432GLL2","com.anthropic.claude-code":"Q6L2SF6YDW",
        "com.anthropic.claudefordesktop":"Q6L2SF6YDW"}
RULE_FORMAT="found matching rule for %d/%{public}@: %{public}@"
PASSIVE_FORMAT="passive mode: action is 'block', so blocking %d/%{public}@"
RULE_PID=re.compile(r"found matching rule for ([1-9][0-9]*)/[^\r\n]+?: (RULE: .+)")
PASSIVE_PID=re.compile(r"passive mode: action is 'block', so blocking ([1-9][0-9]*)/[^\r\n]+")
LOCK=threading.Lock()
PAIRS={}


def enabled():
    import tasks
    try:
        p=tasks.location("task-discovery")
        st=p.lstat()
        return (stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and not st.st_mode & 0o077
                and st.st_size==2 and p.read_bytes()==b"1\n")
    except OSError:
        return False


def boot_session():
    """Live log stream on macOS may use an empty UUID. Never infer one from time."""
    import subprocess,uuid
    try:
        value=subprocess.check_output(["/usr/sbin/sysctl","-n","kern.bootsessionuuid"],
                env={"LC_ALL":"C"},stderr=subprocess.DEVNULL,timeout=2).decode("ascii").strip()
        return value if uuid.UUID(value).int and str(uuid.UUID(value)).upper()==value else None
    except (ValueError,OSError,subprocess.SubprocessError):
        return None


class Stream:
    """Require one preceding message on the same boot, sender and dispatch thread."""
    def __init__(self):
        self.pending={}
        self.boot=boot_session()

    def __call__(self,r):
        if r.get("eventType")!="logEvent" or r.get("subsystem")!=events.SUBSYSTEM:
            return
        path=r.get("processImagePath","")
        boot=r.get("bootUUID")
        # Only an explicit empty string from the live source may use the kernel
        # UUID. The durable log must still match the boot, Mach tick and path.
        key=(self.boot if boot=="" else boot,path,r.get("processID"),r.get("threadID"))
        if not all(key) or not path.endswith("/com.objective-see.lulu.extension"):
            return
        fmt,msg=r.get("formatString"),r.get("eventMessage","")
        at=datetime.fromisoformat(r["timestamp"]).timestamp()
        tick=r["machTimestamp"]
        if "resolver DNS on the app's behalf, so allowing" in msg:
            self.pending.pop(key,None)
            return
        if fmt in (RULE_FORMAT,PASSIVE_FORMAT):
            m=(RULE_PID if fmt==RULE_FORMAT else PASSIVE_PID).fullmatch(msg)
            if len(self.pending)>=256:
                self.pending.clear()
            previous=self.pending.pop(key,None)
            # A DNS rule can be logged even though LuLu then exempts the
            # resolver and never emits a block. It cannot be a web PID hint.
            if fmt==RULE_FORMAT and m and ", endpoint port: 53," in m[2]:
                return
            if (not m or "<private>" in msg or
                    (previous and abs(previous[0]-at)<0.25)):
                self.pending[key]=(at,tick,0,None)
                return
            self.pending[key]=(at,tick,int(m[1]),digest(m[2]) if fmt==RULE_FORMAT else None)
            return
        prior=self.pending.pop(key,None)
        block=events.MESSAGE.fullmatch(msg)
        if not (prior and prior[2] and fmt==events.FORMAT and block and
                prior[1]<tick and 0<=at-prior[0]<=0.25 and
                (prior[3]==digest(block[3]) if prior[3] else block[3]=="(null)")):
            return
        app=digest(block[1])
        ident=digest("incident:"+digest(f"{key[0]}:{tick}:{app}"))
        with LOCK:
            if len(PAIRS)>=512:
                PAIRS.pop(next(iter(PAIRS)))
            PAIRS[ident]=(at,prior[2],app,key[2],path,prior[3] is None)


def birth(pid):
    # Darwin PROC_PIDTBSDINFO, same-user process and microsecond start time.
    buf=ctypes.create_string_buffer(136)
    lib=ctypes.CDLL("/usr/lib/libproc.dylib")
    size=lib.proc_pidinfo(pid,3,0,buf,len(buf))
    require(size==136 and struct.unpack_from("=I",buf,12)[0]==pid and
            struct.unpack_from("=I",buf,20)[0]==os.getuid(),"unavailable_pid")
    sec,us=struct.unpack_from("=QQ",buf,120)
    require(sec>0 and us<1000000,"invalid_start")
    return sec+us/1e6


def lineage(pid,at):
    import tasks,studio
    require(0<birth(pid)<=at,"pid_reused")
    parent,stamp,path,root=tasks.peer(pid)
    chain=[(pid,stamp)]
    for _ in range(10):
        require(parent>1,"unrecognized_agent")
        current=parent
        parent,stamp,exe=tasks.process(current)
        chain.append((current,stamp))
        if Path(exe).name in ("zsh","bash","fish","sh","env","make","xargs"):
            continue
        try:
            identity=studio.identity(exe)
        except (Problem,OSError):
            continue
        name=identity.split(":")[0]
        if name in AGENTS and ":Developer ID Application: " in identity and identity.endswith("("+AGENTS[name]+")"):
            require(birth(pid)<=at and birth(current)<=at,"pid_reused")
            return dict(project=root,agent=exe,identity=identity,exe=path),tuple(chain)
    raise Problem("unrecognized_agent")


def title(root,operation):
    name=Path(root).name
    if (not re.fullmatch(r"[\w .-]{1,42}",name) or name.startswith(".")
            or re.search(r"(?i)token|secret|password|xox.|sk-|[a-z0-9_-]{24}",name)):
        name="프로젝트 "+digest(root)[:8]
    return name+" · "+operation


def runtime(path):
    import bottle
    exe=Path(path)
    require(exe.is_relative_to(bottle.CELLAR),"not_homebrew")
    formula=exe.relative_to(bottle.CELLAR).parts[0]
    require(re.fullmatch(r"python@3[.][0-9]+",formula),"unsupported_runtime")
    keg=bottle.current(formula)
    bottle.receipt(keg)
    app=keg/"Frameworks/Python.framework/Versions"/formula.split("@")[1]/"Resources/Python.app"
    require(bottle.binary(app)==exe,"unexpected_runtime")
    stamp=bottle.verify(keg,[app],bottle.catalog()[formula])[exe]
    return dict(app=str(app),sha=stamp,formula=formula)


def correlate(row):
    if not enabled():
        return None
    with LOCK:
        data=PAIRS.get(row["id"])
    # The dictionary key already binds boot UUID, exact Mach tick and app.
    # log show and log stream project this tick onto wall time differently.
    if (data and abs(data[0]-row["first"])<=.020 and data[2]==row["app"]
            and 0<=time.time()-row["first"]<60):
        return (row["first"],*data[1:])
    return None


def invocation(pid,item):
    """Inspect only a verified agent child, never shell arguments or environment."""
    import subprocess
    exe=item["exe"]
    raw=subprocess.check_output(["/bin/ps","-ww","-p",str(pid),"-o","command="],
                  stderr=subprocess.DEVNULL,timeout=1,env={"LC_ALL":"C"})
    require(len(raw)<4096,"long_command")
    line=raw.decode().strip()
    require(line.startswith(exe+" "),"ambiguous_executable")
    tail=re.sub(r"^(?:-(?:B|I|s|u|E) +)*","",line[len(exe)+1:])
    if re.fullmatch(r"-m pip (?:install|download|index versions) [A-Za-z0-9][a-zA-Z0-9._=-]{0,90}",tail):
        return "python_package",None
    require(re.fullmatch(r"[\w./ -]{1,512}[.]py",tail) and not tail.startswith("-"),"not_a_script")
    root=Path(item["project"])
    path=root/tail
    require(root!=Path.home() and root!=Path("/") and path.is_relative_to(root)
            and path.resolve(strict=True)==path and path.is_file(),"outside_project")
    # ps joins argv with spaces. Do not confuse two arguments with a filename.
    for i,c in enumerate(tail):
        if c==" ":
            require(not (root/tail[:i]).is_file(),"ambiguous_script")
    return "script",path


def read_source(path,at):
    import bottle
    st=path.lstat()
    require(st.st_uid==os.getuid() and st.st_ctime<=at and st.st_mtime<=at,"script_changed")
    return bottle.regular(path,256*1024)


def task_identity(data):
    at,pid,app,_,_,_=data
    item,chain=lineage(pid,at)
    exe=Path(item["exe"])
    names=[exe,*[p for p in exe.parents if p.suffix==".app"]]
    require(any(digest(str(p))==app for p in names),"wrong_executable")
    return item,chain


def flow(event):
    """Only a grouping hint. The coordinator still verifies the full flow."""
    if event.web_site is None and not event.request_host:
        return None
    ident=digest("incident:"+event.key)
    data=correlate(dict(id=ident,first=event.at,app=event.app))
    if not data:
        return None
    import tasks
    with tasks.LOCK:
        possible=[t for t in tasks.ACTIVE.values() if t.item.get("shell")
                  and data[1]==t.pid and digest(t.item["app"])==event.app
                  and t.begin<=event.at<=t.begin+22 and (not t.failed or event.at<=t.failed+0.25)
                  and (data[5] or t.host==event.request_host)]
        if len(possible)!=1:
            return None
        t=possible[0]
        t.observed=True
        return digest(t.token),digest(repr((t.chain[0],t.item["project"],t.item["exe"])))


def record(db,row):
    import subprocess
    data=correlate(row)
    if not data:
        return
    try:
        item,_=task_identity(data)
        name=item["identity"].split(":")[0]
        operation="에이전트 도구 실행"
        if item["exe"].endswith("/Python.app/Contents/MacOS/Python"):
            operation="Python 실행"
            try:
                kind,_=invocation(data[1],item)
                operation="Python 패키지 조회" if kind=="python_package" else "Python 스크립트 실행"
            except (Problem,OSError,ValueError,subprocess.SubprocessError):
                pass
        db.execute("INSERT OR IGNORE INTO task_links VALUES(?,?,?,?,?)",
                   (row["id"],name,title(item["project"],operation),"not_requested",time.time()))
    except (Problem,OSError,ValueError,subprocess.SubprocessError):
        return


def purpose(pid,item,at,host):
    import task_intent
    kind,source=invocation(pid,item)
    if kind=="python_package":
        require(not item.get("shell") and host in ("pypi.org","files.pythonhosted.org"),"not_official_registry")
        return "Python 패키지 조회",None,None,"service_agent_package"
    code=read_source(source,at)
    site=item.get("site")
    require(not item.get("shell") or (site and site[0]>0),"missing_call_site")
    try:
        signal,operation=task_intent.analyze(code,host,site)
    except (SyntaxError,RecursionError,UnicodeError,ValueError,TypeError,AttributeError,IndexError,OverflowError):
        raise Problem("invalid_source") from None
    return operation,str(source),hashlib.sha256(code).hexdigest(),signal


def discover(row,ev):
    import tasks
    data=correlate(row)
    if not data:
        return None
    at,pid,_,sender,image,passive=data
    require((ev.at,ev.pid,ev.sender)==(at,sender,image) and not passive and ev.detail!="(null)","unbound_flow")
    item,chain=task_identity(data)
    require(item["exe"]==ev.path+"/Contents/MacOS/Python","not_python")
    import instructions
    operation,source,sha,signal=purpose(pid,item,at,ev.host)
    require(not (source and item["identity"].startswith("codex:") and instructions.enabled()),
            "missing_instruction_channel")
    item.update(runtime(item["exe"]))
    require(item["app"]==ev.path,"wrong_runtime")
    item.update(discovered=True,origin=row["id"],source=source,source_sha=sha,operation=operation,signal=signal)
    ticket=tasks.Ticket(title(item["project"],operation),item,digest(ev.host),pid,chain,begin=at,failed=at)
    ticket.ready.set()
    validate(ticket,ev)
    with tasks.LOCK:
        if any(t.host==ticket.host and t.item["app"]==ev.path for t in tasks.ACTIVE.values()):
            raise Problem("concurrent_task")
        tasks.ACTIVE[ticket.token]=ticket
    return ticket


def validate(t,ev):
    import bottle,tasks
    p=t.item
    data=correlate(dict(id=p["origin"],first=ev.at,app=digest(ev.path)))
    require(data and data[1]==t.pid and data[3:5]==(ev.pid,ev.sender) and
            t.begin==ev.at and t.host==digest(ev.host),"task_expired")
    item,chain=task_identity(data)
    require(chain==t.chain and all(p[k]==v for k,v in item.items()) and
            purpose(t.pid,item,ev.at,ev.host)==(p["operation"],p["source"],p["source_sha"],p["signal"])
            and tasks.checksum(p["exe"])==p["sha"] and
            Path(p["exe"]).is_relative_to(bottle.current(p["formula"])),"task_changed")


def shell_enabled():
    import tasks
    try:
        p=tasks.location("task-shell")
        st=p.lstat()
        return (enabled() and stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid()
                and not st.st_mode&0o077 and st.st_size==2 and p.read_bytes()==b"1\n")
    except OSError:
        return False


def shell_ticket(pid,host):
    import tasks
    require(shell_enabled(),"shell_disabled")
    # Record the kernel peer before connect. A reservation never authorizes a rule.
    parent,started,path,root=tasks.peer(pid)
    exe=Path(path)
    require(exe.name=="Python" and exe.parents[2].name=="Python.app"
            and str(exe).startswith("/opt/homebrew/Cellar/python@"),"wrong_client")
    item=dict(shell=True,app=str(exe.parents[2]),exe=path,project=root)
    return tasks.Ticket("",item,host,pid,((pid,started),(parent,None)))


def verify_failed(t):
    # Successful network traffic never pays the signed-chain verification cost.
    item,chain=lineage(t.pid,t.begin)
    require(chain[0]==t.chain[0] and chain[1][0]==t.chain[1][0]
            and all(item[k]==t.item[k] for k in ("exe","project")),"changed_process")
    operation="Python 공개 HTTPS 조회"
    t.item.update(item,operation=operation)
    t.name=title(item["project"],operation)
    t.chain=chain


def first_destination(row,ev,rules):
    """Bind a first passive IP verdict to the single new rule and the live caller."""
    from dataclasses import replace
    import eligibility,service_policy,tasks
    data=correlate(row)
    if not (data and data[5] and ev.path.endswith("/Resources/Python.app")):
        return ev
    require(shell_enabled() and ev.at==data[0] and (ev.pid,ev.sender)==data[3:5],"unbound_passive")
    fresh=[r for r in rules if r["key"]==ev.path and r["path"]==ev.path
           and r["type"]==4 and r["action"]==0 and r.get("endpointPort")=="443"
           and abs(r["creation"]["NS.time"]+eligibility.APPLE_EPOCH-ev.at)<=1]
    require(len(fresh)==1,"ambiguous_first_rule")
    host=fresh[0]["endpointAddr"]
    require(service_policy.host_ok(host) and ev.host in (ev.peer,host),"wrong_first_destination")
    bound=replace(ev,host=host)
    active=tasks.candidates(bound)
    require(len(active)==1 and active[0].item.get("shell") and active[0].pid==data[1],
            "missing_first_request")
    return bound


def bind(t,row,ev):
    require(shell_enabled() and row is not None,"missing_task")
    data=correlate(row)
    require(data and data[1]==t.pid and data[3:5]==(ev.pid,ev.sender)
            and data[0]==ev.at and digest(ev.path)==data[2],"client_not_proven")
    if "origin" in t.item:
        require(t.item["origin"]==row["id"],"other_flow")
        return
    operation,source,sha,signal=purpose(t.pid,t.item,ev.at,ev.host)
    verified=runtime(t.item["exe"])
    require(verified["app"]==ev.path,"runtime_mismatch")
    t.item.update(verified,origin=row["id"],source=source,source_sha=sha,operation=operation,signal=signal)
    import instructions
    instructions.bind(t,ev.host)
    t.name=title(t.item["project"],operation)


def validate_shell(t,ev):
    import tasks,bottle,instructions
    p=t.item
    data=correlate(dict(id=p["origin"],first=ev.at,app=digest(ev.path)))
    require(shell_enabled() and data and data[1]==t.pid and data[3:5]==(ev.pid,ev.sender),
            "wrong_socket_peer")
    item,chain=task_identity(data)
    instructions.recheck(t)
    require(purpose(t.pid,p,ev.at,ev.host)==(p["operation"],p["source"],p["source_sha"],p["signal"]),
            "changed_task_input")
    require(t.chain==chain and all(p[k]==v for k,v in item.items())
            and t.host==digest(ev.host) and p["app"]==ev.path
            and tasks.checksum(p["exe"])==p["sha"]
            and Path(p["exe"]).is_relative_to(bottle.current(p["formula"])),"changed_client")
