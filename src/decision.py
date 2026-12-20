"""App-owned notification policy. The model gets enums and returns one enum."""
import errno
import byok
import task_intent
import preferences
import re
import homelab
import http.client
import ipaddress
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import sys
import time
from urllib.parse import urlsplit

from common import Problem, emit

MODELS = ("decider-4b", "d3-lite", "decider-0.8b", "d3-nano")
VOTES = ("notify", "record", "observe")
SERVICES = {"registry":"Official package registry for a verified development tool.",
            "update":"Verified app update feed or vendor update service.",
            "api":"Application API declared in signed vendor code.",
            "login":"Sign-in endpoint specified by the installed application.",
            "download":"Vendor download service embedded in the installed application."}
SIGNALS = {
    **{"service_"+key:value for key,value in SERVICES.items()},
    **task_intent.signals(),
    "service_agent_package":"A signed coding agent started the verified Python interpreter to fetch a package from the official Python package registry. Shared runtime.",
    "service_task_get":"Signed agent running an enrolled public listing GET from its verified project and Python runtime. Exact approved HTTPS destination. Other scripts using the same runtime can reach this host.",
    "service_home_web":"Verified browser or dedicated client using a registered private web service.",
    "service_home_api":"Verified client or approved runtime using a registered private application API.",
    "service_home_inference":"Verified client using a registered private inference service.",
    "service_embedded_registry": ("The signed executable contains this exact official package registry HTTPS origin. "
                                  "Service purpose: software package lookup or download."),
    "reporting": "Known logging or crash reporting service. Rule coverage is unconfirmed.",
    "suspected": "A label suggests telemetry, but there is no independent confirmation.",
    "diagnostic": "Only an exact optional crash or usage reporting service was blocked.",
    "functional": "An app service such as an API, login, update or file download was blocked.",
    "dns": "Network name resolution was blocked, which may break connectivity.",
    "package": "Likely package registry access. A download or update could fail. Match is inferred.",
    "numeric": "One numeric destination, no rule or identified service yet.",
    "unknown": "Unknown purpose. There is no proof this is diagnostic traffic.",
    "mixed": "Multiple types of connections. A functional service may be affected.",
}
QUESTION = ("Choose notify if a function might break, record if this is optional crash reporting "
            "or telemetry only, observe if the service is unidentified.")
SERVICE_QUESTION = ("Choose expected if this verified service fits the app's function. "
                    "Choose review for unclear, unnecessary, diagnostic or suspicious traffic.")


def question_for(signal):
    if signal.startswith("service_input_"):
        return task_intent.QUESTION
    return SERVICE_QUESTION if signal.startswith("service_") else QUESTION


def choices(signal):
    return ("expected","review") if signal.startswith("service_") else VOTES


SCHEMA = """CREATE TABLE IF NOT EXISTS decisions(
 id TEXT PRIMARY KEY, signal TEXT, model TEXT, vote TEXT, outcome TEXT, changed REAL)"""


def config_path():
    import triage
    return triage.STATE / "model.json"


def remote(cfg,model):
    selected=cfg.get("model","auto")
    return model in MODELS if selected=="auto" else model==selected and valid_model(model)


def valid_model(name):
    return (isinstance(name,str) and name not in ("failed","unavailable","apple-local","apple-service",byok.NAME)
            and not name.startswith(("sk-","xox","ghp_"))
            and bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9./:_+-]{0,95}",name)))


def validate(cfg):
    if (not isinstance(cfg,dict) or set(cfg) not in ({"provider","model","host","port"},{"provider","model","host","port","tls"})
            or cfg["provider"]!="halogen" or not valid_model(cfg["model"]) or type(cfg.get("tls",False)) is not bool
            or type(cfg["port"]) is not int or not 1 <= cfg["port"] <= 65535):
        raise Problem("invalid_model_config")
    try:
        ip = ipaddress.IPv4Address(cfg["host"])
    except ValueError:
        raise Problem("invalid_model_host") from None
    if str(ip)!=cfg["host"] or not (ip.is_loopback or any(ip in ipaddress.ip_network(net)
            for net in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"))):
        raise Problem("invalid_model_host")
    return cfg


def settings():
    path=config_path()
    try:
        info=path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_nlink!=1
                or info.st_size>1024 or info.st_mode & 0o077):
            raise Problem("unsafe_model_config")
        return validate(json.loads(path.read_text()))
    except FileNotFoundError:
        return None
    except (ValueError,OSError):
        raise Problem("invalid_model_config") from None


def access(cfg):
    validate(cfg)
    return cfg["host"],cfg["port"],os.environ.get("LULUCTL_MODEL_KEY","")


def request(host,port,key,route,payload=None,*,tls=False):
    factory=http.client.HTTPSConnection if tls else http.client.HTTPConnection
    connection=factory(host,port,timeout=preferences.read()["timeout_ms"]/1000)
    try:
        headers={"Content-Type":"application/json"}
        if key:
            headers["x-api-key"]=key
        connection.request("GET" if payload is None else "POST", "/v1/"+route,
                           None if payload is None else json.dumps(payload), headers)
        result=connection.getresponse()
        if result.status in (401,403):
            raise Problem("model_auth")
        if result.status in (408,429,500,502,503,504):
            raise Problem("model_busy")
        if result.status!=200:
            raise Problem("model_request_failed")
        return json.loads(result.read(131072))
    finally:
        connection.close()


def infer(cfg,signal,repeated,category="other",signature="unknown",stage=lambda name: None):
    validate(cfg)
    import discovery
    if (signal not in SIGNALS or type(repeated) is not bool
            or category not in (*discovery.KINDS,"application","other") or signature not in discovery.SIGNATURES):
        raise Problem("invalid_model_facts")
    stage("credentials")
    server=access(cfg)
    stage("inventory")
    transport={"tls":True} if cfg.get("tls") else {}
    loaded={m["id"] for m in request(*server,"models",**transport)["data"]}
    wanted=MODELS if cfg["model"]=="auto" else (cfg["model"],)
    model=next((name for name in wanted if name in loaded),None)
    if not model:
        raise Problem("model_unavailable")
    facts=f"App class: {category}. Signature: {signature}. "
    facts+=SIGNALS[signal]+(" Repeated attempts." if repeated else " Single attempt.")
    question=question_for(signal)
    schema=dict(type="object",properties=dict(choice=dict(type="string",enum=choices(signal))),required=["choice"])
    payload=dict(model=model,messages=[dict(role="user",content=facts+" "+question)],max_tokens=32,temperature=0,
                 response_format=dict(type="json_schema",json_schema=dict(description=question,schema=schema)))
    stage("inference")
    response=request(*server,"chat/completions",payload,**transport)
    stage("validation")
    if response["model"]!=model:
        raise Problem("model_mismatch")
    result=json.loads(response["choices"][0]["message"]["content"])
    if set(result)!={"choice"} or result["choice"] not in choices(signal):
        raise Problem("invalid_model_reply")
    return model,result["choice"]


STAGES = ("startup","credentials","inventory","inference","validation")
ERRORS = {"byok_unconfirmed","model_timeout","model_transport","model_busy","model_auth","model_request_failed","model_unavailable","model_mismatch",
    "model_credentials_unavailable","invalid_model_profile","invalid_model_facts","invalid_model_reply",
    "invalid_model_config","invalid_model_host","model_off","model_helper","model_internal"}


TRANSPORT={errno.EHOSTUNREACH:"host_unreachable",errno.ENETUNREACH:"network_unreachable",
           errno.ECONNRESET:"connection_reset",errno.ECONNREFUSED:"connection_refused",
           errno.EACCES:"access_denied",errno.EPERM:"permission_denied",errno.EADDRNOTAVAIL:"no_address"}
ERRORS.update(TRANSPORT.values())
PATH_REASONS={"local_network_denied","wifi_denied","cellular_denied","vpn_inactive",
              "route_unsatisfied","route_available","unknown"}
TRANSPORT_FAILURES=set(TRANSPORT.values())|{"model_timeout","model_transport","model_busy"}
TRANSPORT_FAILURES.update("host_unreachable_"+s for s in PATH_REASONS)
ERRORS.update(TRANSPORT_FAILURES)


def error_code(exc):
    if isinstance(exc,Problem) and str(exc) in ERRORS:
        return str(exc)
    if isinstance(exc,TimeoutError):
        return "model_timeout"
    if isinstance(exc,OSError) and exc.errno in TRANSPORT:
        return TRANSPORT[exc.errno]
    if isinstance(exc,(OSError,http.client.HTTPException)):
        return "model_transport"
    if isinstance(exc,(KeyError,TypeError,ValueError,IndexError)):
        return "invalid_model_reply"
    return "model_internal"


def helper():
    probe=False
    try:
        cfg=settings()
        fields=json.loads(sys.stdin.read(1024))
        if fields[:1] in (["inventory"],["inventory-status"],["discover"]):
            return homelab.helper(fields)
        if not cfg:
            raise Problem("model_off")
        if fields[:1] in (["byok"],["byok-test"]):
            return byok.helper(fields)
        if fields==["request-access"]:
            import network_path
            host,port,_=access(cfg)
            route=network_path.inspect(host,port,wait=True)
            print("path",route)
            return 0 if route=="route_available" else 2
        probe=len(fields)==5 and fields[-1]=="monitor-test"
        signal,repeated,category,signature=fields[:4] if probe else fields
        model,vote=infer(cfg,signal,repeated,category,signature,
                         stage=lambda name: print("stage",name,flush=True))
        print("result",model,vote)
    except Exception as exc:
        reason=error_code(exc)
        if probe and reason=="host_unreachable":
            try:
                import network_path
                host,port,_=access(cfg)
                reason+="_"+network_path.inspect(host,port)
            except Exception:
                pass
        print("failure",reason)
        return 2


def isolated(cfg,facts,stage):
    python=sys.executable
    cmd=[python,"-I","-B",Path(sys.argv[0]).absolute(),"_model"]
    def progress(output):
        for line in output.splitlines():
            if line.startswith("stage ") and line[6:] in STAGES:
                stage(line[6:])
    with tempfile.TemporaryDirectory() as cwd:
        try:
            r=subprocess.run(cmd,input=json.dumps(facts).encode(),cwd=cwd,timeout=2+2*preferences.read()["timeout_ms"]/1000 if cfg["model"]=="auto" else 5,
                             stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        except subprocess.TimeoutExpired as exc:
            progress((exc.stdout or b"").decode(errors="replace"))
            raise Problem("model_timeout") from None
        except OSError:
            raise Problem("model_helper") from None
    output=r.stdout.decode(errors="replace")
    progress(output)
    fields=output.strip().rpartition("\n")[2].split()
    if r.returncode:
        if len(fields)==2 and fields[0]=="failure" and fields[1] in ERRORS:
            raise Problem(fields[1])
        raise Problem("model_helper")
    if (len(fields)!=3 or fields[0]!="result" or not remote(cfg,fields[1])
            or fields[2] not in choices(facts[0]) or cfg!=settings()):
        raise Problem("invalid_model_reply")
    return fields[1],fields[2]


def decide(cfg,signal,repeated,category="other",signature="unknown",*,trace=None,probe=False):
    facts=(signal,repeated,category,signature)
    started=time.monotonic()
    phase="startup"
    def stage(value):
        nonlocal phase
        phase=value
    issue=""
    try:
        if Path(sys.argv[0]).name=="cli.pyz":
            result=isolated(cfg,facts+("monitor-test",) if probe else facts,stage)
        else:
            result=infer(cfg,*facts,stage=stage)
    except Exception as exc:
        reason=error_code(exc)
        issue=phase+"/"+reason
        emit(error=True,issue="decision_unavailable",reason=reason,stage=phase)
        result=("unavailable","failed")
    if trace is not None:
        trace.update(attempts=1,elapsed_ms=round((time.monotonic()-started)*1000),
                     issues=issue,input_signal=signal if signal in SIGNALS else "unknown")
    return result


def on_device(signal,repeated,category,signature):
    import discovery,triage
    if (signal not in SIGNALS or type(repeated) is not bool
            or category not in (*discovery.KINDS,"application","other")
            or signature not in discovery.SIGNATURES):
        return "failed"
    binary=Path(sys.argv[0]).absolute().parent.parent/"MacOS/luluctl"
    if not binary.is_file():
        return "failed"
    facts=f"App class: {category}. Signature: {signature}. "+SIGNALS[signal]
    facts+=(" Repeated attempts." if repeated else " Single attempt.")
    vote=triage.run([binary,"_route"],facts,3)
    return vote if vote in VOTES else "failed"


def fallback_service(cfg,signal,repeated,category,model,vote,trace,*,task_host=None):
    # Never replace a remote review, invalid response or authentication failure.
    if (cfg.get("policy",preferences.DEFAULTS)["fallback"]=="off" or vote!="failed" or model!="unavailable" or not cfg.get("apple")
            or cfg["decision"].get("model")!="auto" or signal not in SIGNALS
            or not signal.startswith("service_") or trace.get("issues","").split("/")[-1] not in TRANSPORT_FAILURES):
        return model,vote
    import triage,discovery
    if cfg!=triage.settings() or category not in (*discovery.KINDS,"application","other"):
        return model,vote
    binary=Path(sys.argv[0]).absolute().parent.parent/"MacOS/luluctl"
    if not binary.is_file():
        trace["issues"]+=",local/unavailable"
        return model,vote
    facts=(task_intent.compact(signal) if signal.startswith("service_input_") else
           f"App class: {category}. Signature: verified. "+SIGNALS[signal])
    facts+=(" Repeated attempts." if repeated else " Single attempt.")
    start=time.monotonic()
    # Bind the local review to the real destination. Never modify the shared
    # facts, trace or signal sent to external classifiers, even on timeout.
    if task_host and signal.startswith("service_input_"):
        import service_policy
        if service_policy.host_ok(task_host):
            local=f"{facts} Host: {task_host}"
            if len(local)<300:
                facts=local
    result=triage.run([binary,"_service"],facts,5)
    trace["elapsed_ms"]+=round((time.monotonic()-start)*1000)
    if result not in choices(signal):
        trace["issues"]+=",local/unavailable"
        return model,vote
    return "apple-service",result


def service_model(cfg,model):
    if model==byok.NAME:
        return bool(byok.pin() and cfg.get("apple") and cfg.get("decision",{}).get("model")=="auto"
                    and cfg.get("policy",preferences.DEFAULTS)["fallback"]=="enrolled")
    return remote(cfg.get("decision",{}),model) or (model=="apple-service" and cfg.get("apple") and cfg.get("policy",preferences.DEFAULTS)["fallback"]!="off"
                               and cfg.get("decision",{}).get("model")=="auto")


def outcome(signal,vote,repeated,signature="unknown"):
    # The model cannot silence unknown or mixed traffic or authorize a rule.
    if signal=="diagnostic" and signature=="verified" and vote=="record":
        return "record"
    if signal in ("numeric","unknown") and not repeated and vote=="observe":
        return "observe"
    return "notify"


PROBE="""CREATE TABLE IF NOT EXISTS model_probe(
 id INTEGER PRIMARY KEY CHECK(id=1), created REAL, state TEXT, result TEXT)"""


def probe_worker(db,cfg):
    row=db.execute("SELECT created FROM model_probe WHERE state='pending'").fetchone()
    if not row or not cfg.get("decision") or not 0<=time.time()-row[0]<8:
        return
    if not db.execute("UPDATE model_probe SET state='running' WHERE state='pending' AND created=?",
                      (row[0],)).rowcount:
        return
    trace={}
    model,vote=decide(cfg["decision"],"service_registry",False,"developer","verified",trace=trace,probe=True)
    model,vote=fallback_service(cfg,"service_registry",False,"developer",model,vote,trace)
    if homelab.location().exists():
        try:
            trace["inventory"]=homelab.status()
        except Exception:
            trace["inventory"]="unavailable"
    db.execute("UPDATE model_probe SET result=?,state='done' WHERE state='running' AND created=?",
               (json.dumps(dict(model=model,vote=vote,**trace)),row[0]))


def monitor_test():
    import recovery,spool,triage
    recovery.installed()
    with spool.connect(triage.STATE,"desktop") as db:
        db.execute(PROBE)
        started=time.time()
        if not db.execute("""INSERT INTO model_probe VALUES(1,?,'pending','')
                  ON CONFLICT(id) DO UPDATE SET created=excluded.created,state='pending',result=''
                  WHERE model_probe.created<excluded.created-15""",(started,)).rowcount:
            raise Problem("probe_busy")
        for _ in range(75):
            row=db.execute("SELECT result FROM model_probe WHERE created=? AND state='done'",(started,)).fetchone()
            if row:
                info=json.loads(row[0])
                emit(kind="monitor_model_test",**info)
                return int(info["vote"]=="failed" or not remote(settings() or {},info["model"]))
            time.sleep(.2)
        raise Problem("monitor_probe_timeout")


def request_access(cfg):
    """Ask macOS for access from the installed app, never from an exempt terminal."""
    import recovery
    recovery.installed()
    if not cfg:
        raise Problem("model_off")
    validate(cfg)
    python=sys.executable
    package=Path(sys.argv[0]).absolute()
    # LaunchServices starts the installed application in its own GUI context.
    if os.environ.get("LULUCTL_ACCESS_WINDOW")!="1":
        subprocess.run(["/usr/bin/open","-n","-W",str(package.parents[2]),
                        "--env","LULUCTL_ACCESS_WINDOW=1","--args","model","request-access"],
                       check=True,timeout=55)
        return monitor_test()
    with tempfile.TemporaryDirectory() as cwd:
        result=subprocess.run([python,"-I","-B",package,"_model"],cwd=cwd,
            input=b'["request-access"]',capture_output=True,timeout=47)
        return int(result.returncode!=0)


def command(args):
    import triage,monitor,spool
    path=config_path()
    if args.action=="configure":
        if args.port is not None and not args.host:
            raise Problem("port_requires_host")
        cfg=dict(provider="halogen",model=args.model,host=args.host,port=args.port if args.port is not None else 8731)
        if args.endpoint:
            url=urlsplit(args.endpoint)
            if (url.scheme not in ("http","https") or url.username is not None or
                    url.path.rstrip("/")!="/v1" or url.query or url.fragment):
                raise Problem("invalid_model_endpoint")
            cfg.update(host=url.hostname,port=url.port if url.port is not None else
                       (443 if url.scheme=="https" else 80),tls=url.scheme=="https")
        validate(cfg)
        path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        st=path.parent.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode & 0o077:
            raise Problem("unsafe_model_config")
        monitor.atomic(path,json.dumps(cfg))
    if args.action=="off":
        path.unlink(missing_ok=True)
        byok.marker().unlink(missing_ok=True)
    cfg=settings()
    if args.action in ("confirm-openai-byok","disable-byok"):
        return byok.configure(args.action=="confirm-openai-byok",getattr(args,"model",byok.MODEL))
    if args.action=="request-access":
        return request_access(cfg)
    if args.action=="monitor-test":
        if not cfg:
            raise Problem("model_off")
        return monitor_test()
    if args.action=="test":
        if not cfg:
            raise Problem("model_off")
        failed=False
        for signal,repeated in (("functional",True),("diagnostic",True),("numeric",False)):
            signature="unknown" if signal=="numeric" else "verified"
            trace={}
            model,vote=decide(cfg,signal,repeated,signature=signature,trace=trace)
            emit(kind="model_test",signal=signal,model=model,vote=vote,
                 outcome=outcome(signal,vote,repeated,signature),**trace)
            failed |= vote=="failed"
        return int(failed)
    recent=[]
    calls=[]
    if (path.parent/"luluctl-v1.sqlite").exists():
        with spool.connect(path.parent,"desktop") as db:
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='decisions'").fetchone():
                recent=[dict(r) for r in db.execute("""SELECT signal,model,vote,outcome,changed
                        FROM decisions ORDER BY changed DESC LIMIT 12""")]
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='model_calls'").fetchone():
                calls=[dict(r) for r in db.execute("""SELECT substr(id,1,8) incident, input_signal,
                       attempts,elapsed_ms,issues,model,vote,changed FROM model_calls
                       JOIN decisions USING(id) ORDER BY changed DESC LIMIT 12""")]
    emit(kind="model_settings",calls=calls,byok=byok.NAME if byok.pin() else "off",enabled=bool(cfg),provider="halogen" if cfg else None,
         model=cfg["model"] if cfg else None, recent=recent)


def profile(row):
    import discovery,eligibility,review
    from common import digest
    try:
        paths={r["path"] for r in eligibility.decode(review.ARCHIVE.read_bytes())
               if digest(r["path"])==row["app"]}
        if len(paths)==1:
            data=discovery.inspect(paths.pop(),row["first"])
            return (row["category"] if data["kind"]=="unknown" else data["kind"],data["signature"])
    except (Problem,OSError,KeyError,TypeError,ValueError):
        pass
    return row["category"],"unknown"


def process(db,cfg,row):
    """Run before delivery. No calls to a conversational agent or rule writer."""
    import triage,routing,spool,standing,service_policy
    ident=row["id"]
    item=db.execute("""SELECT d.signal,i.total,q.state FROM decisions d JOIN incidents i USING(id)
                     JOIN routing q USING(id) WHERE d.id=?""",(ident,)).fetchone()
    if not item or item["state"]!="reviewing":
        db.execute("UPDATE reviews SET done=-1 WHERE id=?",(ident,))
        return
    if item["total"]==1 and standing.resolved(db,row):
        return
    signal=item["signal"]
    import agent_work
    agent_work.record(db,row)
    import history_scope
    context=history_scope.incident(row)
    unfamiliar=bool(context and context["state"]!="known")
    category,signature=profile(row)
    if context and not unfamiliar:
        category=context["role"]
    # The package hint can only escalate to a question. Keep the original
    # signal for grouping, model vetoes and every permission check.
    hint=False
    match=service_policy.assess(db,row,signal,context,time.time())
    if not match and signal=="numeric" and item["total"]==1:
        import notice
        hint=bool(notice.describe(routing.lookup(db,ident)).get("package_hint"))
    trace={}
    if match:
        if service_policy.fold_repeat(db,ident,match,time.time()):
            return
        signature="verified"
    prompt="service_"+match.role if match else ("package" if hint else signal)
    if match and match.role=="task_get":
        import tasks
        tasks.link(db,ident,match)
        category="runtime"
        prompt=tasks.prompt(match.binding)
    if match and match.role=="registry":
        import discovery
        if not discovery.bundle(match.plan.evidence.path):
            prompt="service_embedded_registry"
    if prompt.startswith("service_input_") and prompt.endswith("_unclear"):
        model,vote="local-instruction","review"
        trace.update(attempts=0,elapsed_ms=0,issues="instruction/unclear",input_signal=prompt)
    else:
        model,vote=decide(cfg["decision"],prompt,item["total"]>1,
                          category,signature,trace=trace)
    if match:
        model,vote=fallback_service(cfg,prompt,item["total"]>1,category,model,vote,trace,
                                    task_host=match.plan.evidence.host if prompt.startswith("service_input_") else None)
    options=cfg.get("policy",preferences.DEFAULTS)
    if (options["fallback"]!="off" and not match and vote=="failed" and cfg["apple"] and cfg["decision"].get("model")=="auto"
            and trace and cfg==triage.settings()):
        local_start=time.monotonic()
        vote=on_device(trace["input_signal"],item["total"]>1,category,signature)
        trace["elapsed_ms"]+=round((time.monotonic()-local_start)*1000)
        if vote=="failed":
            trace["issues"]+=",local/unavailable"
        else:
            model="apple-local"
    model,vote=byok.fallback(cfg,prompt,item["total"]>1,category,signature,model,vote,trace)
    apple="off"
    # Only the existing, independently prequalified restoration lane needs
    # a second veto. A service vote alone has no authority.
    if (remote(cfg["decision"],model) and not unfamiliar and row["apple"]=="waiting" and vote in ("notify","observe")
            and signal in ("functional","dns","unknown")):
        apple=triage.evaluate("apple",triage.facts(row)+f" service={signal} existing_permit=matched")
    if cfg!=triage.settings():
        raise Problem("review_settings_changed")
    with spool.transaction(db):
        current=db.execute("""SELECT d.signal,i.total,q.state FROM decisions d JOIN incidents i USING(id)
                           JOIN routing q USING(id) WHERE d.id=?""",(ident,)).fetchone()
        if not current or current["state"]!="reviewing":
            db.execute("UPDATE reviews SET done=-1 WHERE id=?",(ident,))
            return
        result=outcome(current["signal"],vote,current["total"]>1,signature)
        if (match or hint or signal!=current["signal"] or unfamiliar or
                (context and context.get("basis") in ("traffic","job") and result=="observe")):
            result="notify"
        if ((result=="observe" and options["unknown"]=="ask") or
                (result=="record" and options["diagnostics"]=="ask")):
            result="notify"
        if time.time()-row["first"]>=spool.BACKFILL:
            result="expired"
        elif (match and preferences.permits(cfg,match.role) and signal==current["signal"] and service_model(cfg,model) and vote=="expected"
              and service_policy.queue(db,row,match,time.time())):
            result="service_pending"
        elif (result=="notify" and vote=="notify" and apple in ("verify","narrow")
              and current["signal"] in ("functional","dns")):
            result="candidate"
        elif (result in ("notify","observe") and options["unknown"]=="observe"
              and signature=="adhoc" and row["apple"]=="off" and not (context or match or hint)
              and vote in ("notify","observe") and current["signal"] in ("unknown","numeric","mixed")
              and db.execute("SELECT 1 FROM runtime_web WHERE id=?",(ident,)).fetchone()):
            if routing.web_batch(db,row["app"],row["first"]):
                result="web_batch"
            elif time.time()<row["first"]+4:
                result="web_wait"
        if match and match.role=="task_get" and result=="notify" and preferences.permits(cfg,match.role):
            result="task_stopped"
        state={"task_stopped":"quiet","web_batch":"quiet","web_wait":"observing","service_pending":"service_pending","candidate":"candidate","record":"quiet","observe":"observing",
               "notify":"ask","expired":"expired"}[result]
        if trace:
            db.execute("""INSERT OR REPLACE INTO model_calls VALUES(?,?,?,?,?)""",
                       (ident,trace["input_signal"],trace["attempts"],trace["elapsed_ms"],trace["issues"]))
        db.execute("UPDATE decisions SET model=?,vote=?,outcome=?,changed=? WHERE id=?",
                   (model,vote,result,time.time(),ident))
        db.execute("UPDATE reviews SET apple=?,done=?,dm=? WHERE id=?",
                   (apple,-1 if vote=="failed" else 1,"quiet" if state=="quiet" else "waiting",ident))
        db.execute("UPDATE routing SET state=?,changed=? WHERE id=?",(state,time.time(),ident))
        if state in ("quiet","expired"):
            db.execute("UPDATE incidents SET status=? WHERE id=?",(state,ident))
    if match and match.role=="task_get" and state!="service_pending":
        tasks.finish(ident,False)
    if state=="service_pending":
        triage.service_ready.set()
    if state=="ask":
        triage.delivery_ready.set()
