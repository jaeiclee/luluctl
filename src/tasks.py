"""Local task evidence. The client never supplies a PID, rule, agent or grant."""
from dataclasses import dataclass,field
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import subprocess
import threading
import time
from urllib.parse import urlsplit

from common import Problem,digest,emit
from eligibility import require

SCHEMA="""CREATE TABLE IF NOT EXISTS task_links(
 id TEXT PRIMARY KEY, agent TEXT, task TEXT, retry TEXT, changed REAL)"""
LOCK=threading.Lock()
ACTIVE={}
SLOTS=threading.BoundedSemaphore(16)


def register(commands):
    parser=commands.add_parser("tasks",help="local agent attribution and verified public GET recovery")
    group=parser.add_subparsers(dest="action",required=True)
    add=group.add_parser("add",help="enroll an exact project, signed agent and public GET requests")
    add.add_argument("name")
    for key in ("project","agent","source","formula"):
        add.add_argument("--"+key,required=True)
    add.add_argument("--url",action="append",required=True)
    group.add_parser("remove").add_argument("name")
    group.add_parser("status")
    shell=group.add_parser("shell",help="enable the signed-agent zsh Python adapter for new shells")
    shell.add_argument("setting",choices=["on","off"])
    context=group.add_parser("instructions",help="locally compare active Codex user instructions to observed reads")
    context.add_argument("setting",choices=["on","off"])
    auto=group.add_parser("auto",help="discover signed agents from live LuLu events; restart the monitor after enabling")
    auto.add_argument("setting",choices=["on","off"])


def location(name):
    import triage
    return triage.STATE/name


def profiles():
    target=location("tasks.json")
    try:
        st=target.lstat()
    except FileNotFoundError:
        return {}
    require(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and st.st_nlink==1
            and not st.st_mode&0o077 and st.st_size<131072,"unsafe_tasks")
    data=json.loads(target.read_bytes())
    require(data.get("v")==1 and isinstance(data.get("tasks"),dict),"invalid_tasks")
    return data["tasks"]


def checksum(path):
    import bottle
    return hashlib.sha256(bottle.regular(Path(path))).hexdigest()


def origin(url):
    import service_policy
    u=urlsplit(url)
    require(u.scheme=="https" and u.hostname and u.netloc==u.hostname and u.path.startswith("/")
            and not u.query and not u.fragment and url=="https://"+u.hostname+u.path
            and url.isascii() and not re.search(r"[\s\\]",url) and service_policy.host_ok(u.hostname)
            and u.hostname not in service_policy.REGISTRIES,"need_public_https_listing")
    return hashlib.sha256(url.encode()).hexdigest(),digest(u.hostname)


def enrollment(args):
    import bottle,studio
    require(re.fullmatch(r"[\w .-]{1,48}",args.name) and 1<=len(args.url)<=64,"invalid_task")
    project=Path(args.project).resolve(strict=True)
    source=(project/args.source).resolve(strict=True)
    require(project.is_dir() and source.is_relative_to(project) and source.suffix==".py","invalid_source")
    agent=str(Path(args.agent).resolve(strict=True))
    identity=studio.identity(agent)
    require(":Developer ID Application: " in identity,"unsigned_agent")
    formula=args.formula
    require(re.fullmatch(r"python@3[.][0-9]+",formula),"unsupported_runtime")
    keg=bottle.current(formula)
    bottle.receipt(keg)
    app=keg/"Frameworks/Python.framework/Versions"/formula.split("@")[1]/"Resources/Python.app"
    exe=bottle.binary(app)
    sha=bottle.verify(keg,[app],bottle.catalog()[formula])[exe]
    adapter=project/"luluctl_task.py"
    return dict(project=str(project),source=str(source),source_sha=checksum(source),agent=agent,
                adapter_sha=checksum(adapter),
                identity=identity,formula=formula,app=str(app),exe=str(exe),sha=sha,
                requests=dict(origin(url) for url in args.url),since=time.time())


def command(args):
    import monitor,preferences,spool,triage
    import agent_work
    import instructions
    if args.action=="instructions":
        with preferences.edit():
            monitor.atomic(location("task-instructions"),"1\n" if args.setting=="on" else "0\n")
    if args.action=="shell":
        import agent_shell
        return agent_shell.configure(args.setting)
    if args.action=="auto":
        with preferences.edit():
            monitor.atomic(location("task-discovery"),"1\n" if args.setting=="on" else "0\n")
    elif args.action not in ("status","instructions"):
        with preferences.edit():
            items=profiles()
            if args.action=="remove":
                require(items.pop(args.name,None) is not None,"no_such_task")
            else:
                require(args.name not in items and len(items)<16,"task_exists_or_full")
                items[args.name]=enrollment(args)
            data=json.dumps(dict(v=1,tasks=items),sort_keys=True)
            require(len(data.encode())<131072,"too_many_tasks")
            monitor.atomic(location("tasks.json"),data)
    items=profiles()
    recent=[]
    if location("luluctl-v1.sqlite").exists():
        with spool.connect(triage.STATE,"desktop") as db:
            if db.execute("SELECT 1 FROM sqlite_master WHERE name='task_links'").fetchone():
                recent=[dict(r) for r in db.execute("""SELECT substr(t.id,1,8) incident,t.agent,t.task,
                    d.outcome,t.retry,t.changed,s.state AS service,d.model,d.vote,m.input_signal AS evidence
                    FROM task_links t JOIN decisions d USING(id) LEFT JOIN model_calls m USING(id)
                    LEFT JOIN service_queue s USING(id)
                    ORDER BY t.changed DESC LIMIT 20""")]
    emit(kind="task_status",instructions=instructions.enabled(),automatic=agent_work.enabled(),agent_shell=agent_work.shell_enabled(),configured=[dict(task=k,agent=v["identity"].split(":")[0],
         formula=v["formula"],requests=len(v["requests"])) for k,v in items.items()],
         socket=location("tasks.sock").is_socket(),recent=recent)


def process(pid):
    # comm only. No arguments, prompts or environment.
    data=subprocess.check_output(["/bin/ps","-ww","-p",str(pid),"-o","uid=,ppid=,lstart=,comm="],
                                timeout=1,stderr=subprocess.DEVNULL,env={"LC_ALL":"C"}).decode().strip()
    parts=data.split(None,7)
    require(len(parts)==8 and int(parts[0])==os.getuid(),"foreign_process")
    return int(parts[1]),tuple(parts[2:7]),parts[7]


def peer(pid):
    parent,started,path=process(pid)
    cwd=subprocess.check_output(["/usr/sbin/lsof","-nP","-a","-p",str(pid),"-d","cwd","-Fn"],
                                timeout=1,stderr=subprocess.DEVNULL).decode().splitlines()
    roots=[s[1:] for s in cwd if s.startswith("n/")]
    require(len(roots)==1,"unknown_project")
    return parent,started,path,roots[0]


def identify(pid,item):
    parent,start,path,root=peer(pid)
    require(path==item["exe"] and root==item["project"],"wrong_client")
    chain=[(pid,start)]
    for _ in range(10):
        require(parent>1,"no_agent")
        current=parent
        parent,stamp,exe=process(current)
        chain.append((current,stamp))
        if exe==item["agent"]:
            return tuple(chain)
    raise Problem("no_agent")


@dataclass(repr=False)
class Ticket:
    name: str
    item: dict
    host: str
    pid: int
    chain: tuple
    begin: float=field(default_factory=time.time)
    token: str=field(default_factory=lambda:secrets.token_hex(16))
    failed: float=0
    incident: str=""
    ready: threading.Event=field(default_factory=threading.Event)
    complete: threading.Event=field(default_factory=threading.Event)
    retry: bool=False
    observed: bool=False


def validate(t):
    import bottle,studio
    p=t.item
    require(profiles().get(t.name)==p and t.begin>=p["since"] and
            identify(t.pid,p)==t.chain and studio.identity(p["agent"])==p["identity"]
            and checksum(p["source"])==p["source_sha"] and checksum(p["exe"])==p["sha"]
            and checksum(Path(p["project"])/"luluctl_task.py")==p["adapter_sha"]
            and Path(p["exe"]).is_relative_to(bottle.current(p["formula"])),"task_changed")


def update_retry(t,status):
    import triage,spool
    with spool.connect(triage.STATE,"desktop") as db:
        db.execute("UPDATE task_links SET retry=?,changed=? WHERE id=?",(status,time.time(),t.incident))


def handle(conn):
    t=None
    try:
        with conn:
            conn.settimeout(2)
            pid=conn.getsockopt(0,2)  # Darwin SOL_LOCAL / LOCAL_PEERPID
            key=conn.recv(64,socket.MSG_WAITALL).decode("ascii")
            if re.fullmatch("[GU][0-9a-f]{32}(?:T[0-9a-f]{30}|0{31})",key):
                import agent_work
                t=agent_work.shell_ticket(pid,key[1:33])
                if key[0]=="U":
                    thread=conn.recv(32,socket.MSG_WAITALL).decode("ascii")
                    require(re.fullmatch("[0-9a-f]{32}",thread),"invalid_thread")
                    t.item["thread_key"]=thread
                if key[33]=="T":
                    t.item["site"]=(int(key[34:40],16),key[40:])
            else:
                require(re.fullmatch("[0-9a-f]{64}",key),"invalid_request")
                found=[]
                for name,item in profiles().items():
                    if key in item["requests"]:
                        try:
                            chain=identify(pid,item)
                        except Problem:
                            continue
                        found.append((name,item,chain))
                require(len(found)==1,"ambiguous_task")
                name,item,chain=found[0]
                t=Ticket(name,item,item["requests"][key],pid,chain)
            with LOCK:
                ACTIVE[t.token]=t
            conn.sendall(b"1")
            conn.settimeout(22)
            if conn.recv(1)!=b"F":
                return
            t.failed=time.time()
            if t.item.get("shell"):
                agent_work.verify_failed(t)
            t.ready.set()
            # Non-firewall failures must not wait through a restart window.
            if not t.complete.wait(7) and (t.incident or t.observed):
                t.complete.wait(48)
            if not t.retry:
                return
            update_retry(t,"requested")
            conn.sendall(b"R")
            update_retry(t,"http_ok" if conn.recv(1)==b"Y" else "unconfirmed")
    except Exception:
        # A disconnected client, denied PID lookup or invalid packet has no authority.
        return
    finally:
        if t:
            with LOCK:
                ACTIVE.pop(t.token,None)
            t.ready.set()
        SLOTS.release()


def listening():
    import agent_work
    return agent_work.shell_enabled() or bool(profiles())


def serve():
    path=location("tasks.sock")
    while True:
        try:
            if not listening():
                time.sleep(2)
                continue
            if os.path.lexists(path):
                require(path.is_socket() and path.lstat().st_uid==os.getuid(),"unsafe_socket")
                path.unlink()
            with socket.socket(socket.AF_UNIX) as server:
                server.bind(str(path))
                path.chmod(0o600)
                server.listen(16)
                server.settimeout(2)
                while listening():
                    try:
                        conn,_=server.accept()
                    except socket.timeout:
                        continue
                    if SLOTS.acquire(False):
                        threading.Thread(target=handle,args=(conn,),daemon=True).start()
                    else:
                        conn.close()
            path.unlink(missing_ok=True)
        except Exception:
            emit(error=True,issue="task_listener_unavailable")
            time.sleep(30)


def start(db):
    db.execute(SCHEMA)
    thread=threading.Thread(target=serve,daemon=True)
    thread.start()
    return thread


def candidates(ev):
    with LOCK:
        for key in list(ACTIVE):
            ticket=ACTIVE[key]
            if ticket.item.get("discovered") and time.time()-ticket.begin>60:
                ACTIVE.pop(key,None)
        return [t for t in ACTIVE.values() if t.item["app"]==ev.path and t.host==digest(ev.host)
                and t.begin<=ev.at<=t.begin+22 and (not t.failed or ev.at<=t.failed+0.25)]


def confirm(ev,token):
    matches=candidates(ev)
    require(len(matches)==1 and matches[0].token==token,"ambiguous_task")
    t=matches[0]
    require(t.failed and 0<=time.time()-t.failed<53,"task_expired")
    if t.item.get("shell"):
        import agent_work
        agent_work.validate_shell(t,ev)
    elif t.item.get("discovered"):
        import agent_work
        agent_work.validate(t,ev)
    else:
        validate(t)
    return t


def match(ev,raw,armed,now,row=None):
    import eligibility,service_policy,ipaddress
    found=candidates(ev)
    if not found and row is not None and ev.path.endswith("/Resources/Python.app"):
        import agent_work
        ticket=agent_work.discover(row,ev)
        if ticket:
            found=[ticket]
    if not found:
        return None
    require(len(found)==1 and found[0].ready.wait(2),"unconfirmed_failure")
    if found[0].item.get("shell"):
        import agent_work
        agent_work.bind(found[0],row,ev)
    t=confirm(ev,found[0].token)
    first=bool(t.item.get("shell") and ev.detail=="(null)")
    require(ev.port=="443" and (first or (ev.detail.startswith("RULE: pid: all, ") and
            ev.detail.endswith(", expiration: never"))) and service_policy.host_ok(ev.host),
            "unverified_request")
    if ev.peer!=ev.host:
        addr=ipaddress.ip_address(ev.peer)
        require(addr.is_global and not addr.is_multicast,"private_peer")
    plan=eligibility.select(raw,ev,ev.path,armed,now,grant=True,task=True,first_task=first)
    rules=eligibility.decode(raw)
    require(all(r["path"]==ev.path for r in rules if r["key"]==ev.path)
            and next(r for r in rules if r["uuid"]==plan.uid).get("protocol") in (None,0,6),
            "ambiguous_task_rule")
    return service_policy.Match(plan,ev.path,t.item["sha"],"task_get",t.token)


def prompt(token):
    with LOCK:
        t=ACTIVE.get(token)
    require(t is not None,"expired_task")
    if t.item.get("shell") or t.item.get("discovered"):
        goal=t.item.get("goal")
        return t.item["signal"]+("_"+goal if goal else "")
    return "service_task_get"


def link(db,ident,m):
    with LOCK:
        t=ACTIVE.get(m.binding)
    require(t is not None,"task_expired")
    db.execute("INSERT OR REPLACE INTO task_links VALUES(?,?,?,?,?)",
               (ident,t.item["identity"].split(":")[0],t.name,
                "caller_managed" if t.item.get("discovered") else "not_requested",time.time()))
    t.incident=ident


def finish(ident,allowed):
    with LOCK:
        for t in ACTIVE.values():
            if t.incident==ident:
                t.retry=allowed
                t.complete.set()
