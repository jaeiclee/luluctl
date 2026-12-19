"""Exact private service bindings. Inspect managed containers only on demand."""
import http.client
import ipaddress
import preferences
import json
import os
from pathlib import Path
import re
import stat
from urllib.parse import urlsplit

from common import digest, Problem, emit
import eligibility
from eligibility import require


def location():
    import triage
    return triage.STATE/"homelab.json"


def inventory():
    p=location()
    if not os.path.lexists(p):
        return {}
    st=p.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and not st.st_mode & 0o077
            and st.st_nlink==1 and st.st_size<32768,"unsafe_inventory")
    entries=json.loads(p.read_text())
    return validate(entries)


def validate(entries):
    require(type(entries) is list and len(entries)<=32,"invalid_inventory")
    result={}
    for item in entries:
        require(isinstance(item,dict),"invalid_inventory")
        extra=item.get("relative","")
        if "relative" in item:
            require(isinstance(extra,str) and re.fullmatch(r"[A-Za-z0-9_@./+ -]{1,255}",extra)
                    and not extra.startswith("/") and ".." not in extra.split("/")
                    and str(Path(extra))==extra and item.get("formula")!="none","invalid_client")
        require(set(item)-{"relative"}=={"server","container","project","service","host","port","target","role","formula"}
                and all(isinstance(x,str) and re.fullmatch(r"[A-Za-z0-9_.@-]{1,100}",x)
                        for k,x in item.items() if k!="relative"),"invalid_inventory")
        endpoint=eligibility.local_endpoint(item["host"]+":"+item["port"])
        require(endpoint not in result and item["role"] in ("api","web","inference") and
                (item["formula"]=="none" or (re.fullmatch(r"[a-z0-9][a-z0-9+@._-]{0,62}",item["formula"])
                    and (extra or re.fullmatch(r"python@[0-9]+[.][0-9]+",item["formula"])))) and
                item["target"].isdigit() and 0<int(item["target"])<=65535,"invalid_inventory")
        result[endpoint]=item
    return result


def check_container(item,c):
    labels=c["Config"]["Labels"]
    require(c["Name"]=="/"+item["container"] and c["State"]["Running"] is True
            and c["State"]["Health"]["Status"]=="healthy"
            and labels["com.docker.compose.project"]==item["project"]
            and labels["com.docker.compose.service"]==item["service"]
            and c["NetworkSettings"]["Ports"][item["target"]+"/tcp"]==[
                dict(HostIp=item["host"],HostPort=item["port"])]
            and re.fullmatch("[a-f0-9]{64}",c["Id"]),"inventory_mismatch")
    return digest(json.dumps(item,sort_keys=True)+c["Id"])


def helper(fields):
    # No command-line host, general-purpose HTTP method or resource selector.
    from hermes_cli.env_loader import load_hermes_dotenv
    from agent.secret_scope import get_secret
    load_hermes_dotenv()
    if fields[0]=="discover":
        print(json.dumps(discover(get_secret,*fields[1:])))
        return 0
    items=inventory()
    if fields==["inventory-status"]:
        count=0
        for item in items.values():
            try:
                inspect(item,get_secret)
                count+=1
            except (Problem,KeyError,TypeError,ValueError):
                continue
        print("healthy",count)
        return 0
    print("binding",inspect(items[tuple(fields[1:])],get_secret))
    return 0


def read_core(get_secret,method,**params):
    url=urlsplit(get_secret("KOMODO_CORE_URL",""))
    require(method in ("ListDockerContainers","InspectDockerContainer"),"invalid_query")
    try:
        ip=ipaddress.IPv4Address(url.hostname)
    except ValueError:
        raise Problem("invalid_core") from None
    require(url.scheme in ("http","https") and url.port and str(ip)==url.hostname and
            (ip.is_loopback or any(ip in ipaddress.ip_network(n) for n in
            ("192.168.0.0/16","172.16.0.0/12","10.0.0.0/8")))
            and not url.username and url.path in ("","/") and not url.query and not url.fragment,
            "invalid_core")
    key=get_secret("KOMODO_API_KEY","")
    secret=get_secret("KOMODO_API_SECRET","")
    require(key and secret,"inventory_unavailable")
    factory=http.client.HTTPSConnection if url.scheme=="https" else http.client.HTTPConnection
    c=factory(url.hostname,url.port,timeout=1.5)
    try:
        body=dict(type=method,params=params)
        c.request("POST","/read",json.dumps(body),{"Content-Type":"application/json",
                  "X-Api-Key":key,"X-Api-Secret":secret})
        res=c.getresponse()
        require(res.status==200,"inventory_unavailable")
        return json.loads(res.read(1048576))
    finally:
        c.close()


def inspect(item,get_secret):
    c=read_core(get_secret,"InspectDockerContainer",server=item["server"],container=item["container"])
    return check_container(item,c)


def discover(get_secret,server,container):
    require(re.fullmatch(r"[A-Za-z0-9_.-]{1,100}",server),"invalid_server")
    containers=read_core(get_secret,"ListDockerContainers",server=server)
    rows=[]
    for c in containers:
        if not c.get("compose_project") or c.get("state")!="running" or c.get("health")!="healthy":
            continue
        name=c["name"]
        if container and name!=container:
            continue
        data=read_core(get_secret,"InspectDockerContainer",server=server,container=name)
        labels=data["Config"]["Labels"]
        for target,bindings in (data["NetworkSettings"]["Ports"] or {}).items():
            if not target.endswith("/tcp") or not bindings or len(bindings)!=1:
                continue
            item=dict(server=server,container=name,project=c["compose_project"],
                      service=labels.get("com.docker.compose.service"),host=bindings[0]["HostIp"],
                      port=bindings[0]["HostPort"],target=target[:-4],role="api",formula="none")
            try:
                validate([item])
                check_container(item,data)
            except (Problem,KeyError,TypeError):
                continue
            rows.append(item)
    return rows


def register(parser):
    actions=parser.add_subparsers(required=True,dest="action")
    for name in ("status","enable","off","inventory","list"):
        actions.add_parser(name)
    for name in ("discover","add"):
        p=actions.add_parser(name)
        p.add_argument("--server",required=True,help="Komodo server name")
        p.add_argument("--container",required=name=="add")
        if name=="add":
            p.add_argument("--port",required=True,help="published host port")
            p.add_argument("--role",choices=("api","web","inference"),required=True)
            p.add_argument("--client",type=Path,help="also trust this exact verified Homebrew app or binary")
    actions.add_parser("remove").add_argument("id",help="service ID from services list")


def identifier(item):
    return digest(json.dumps(item,sort_keys=True))[:12]


def enroll(item,path):
    import bottle
    p=path.expanduser().resolve(strict=True)
    require(p.is_relative_to(bottle.CELLAR),"client_requires_homebrew")
    name=p.relative_to(bottle.CELLAR).parts[0]
    keg=bottle.current(name)
    require(p.is_relative_to(keg),"inactive_version")
    bottle.receipt(keg)
    bottle.verify(keg,[p],bottle.catalog()[name])
    return dict(item,formula=name,relative=str(p.relative_to(keg)))


def manage(args):
    import byok,monitor,triage
    if args.action in ("discover","add"):
        raw=byok.call(["discover",args.server,args.container])
        require(raw,"inventory_unavailable")
        items=validate(json.loads(raw))
        if args.action=="discover":
            emit(kind="available_services",services=[{k:v for k,v in r.items() if k not in ("role","formula")}
                 for r in items.values()])
            return
        found=[x for x in items.values() if x["server"]==args.server and
               x["container"]==args.container and x["port"]==args.port]
        require(len(found)==1,"no_unique_live_binding")
        new=dict(found[0],role=args.role)
        if args.client:
            new=enroll(new,args.client)
    with preferences.edit():
        rows=list(inventory().values())
        if args.action=="add":
            require(all((x["host"],x["port"])!=(new["host"],new["port"]) for x in rows),
                    "already_enrolled")
            rows.append(new)
        if args.action=="remove":
            found=[x for x in rows if identifier(x)==args.id]
            require(len(found)==1,"unknown_service")
            rows.remove(found[0])
        if args.action!="list":
            validate(rows)
            body=json.dumps(rows)
            require(len(body)<32768,"inventory_full")
            monitor.atomic(location(),body)
        emit(kind="services",services=[dict(x,id=identifier(x)) for x in rows])


def binding(host,port):
    import byok
    response=byok.call(["inventory",host,port])
    require(re.fullmatch(r"binding [0-9a-f]{32}",response),"inventory_unavailable")
    return response.split()[1]


def status():
    import byok
    size=len(inventory())
    if not size:
        return dict(enrolled=0,healthy=0)
    value=byok.call(["inventory-status"])
    require(re.fullmatch(r"healthy [0-9]{1,2}",value),"inventory_unavailable")
    count=int(value.split()[1])
    require(count<=size,"inventory_changed")
    return dict(enrolled=size,healthy=count)


def command():
    import recovery
    recovery.installed()
    report=status()
    emit(kind="service_inventory",**report)
    return int(not report["enrolled"] or report["healthy"]!=report["enrolled"])


def client(ev,item):
    import bottle,discovery,history_scope,studio
    p=Path(ev.path)
    require(p.resolve(strict=True)==p and p.stat().st_ctime<=ev.at+1,"changed_path")
    if item["formula"]!="none" and p.is_relative_to(bottle.CELLAR):
        name=item["formula"]
        keg=bottle.current(name)
        relative=item.get("relative")
        if not relative:
            version=name.partition("@")[2]
            require(re.fullmatch(r"python@[0-9]+[.][0-9]+",name) and item["role"]=="api","unregistered_client")
            relative=f"Frameworks/Python.framework/Versions/{version}/Resources/Python.app"
        require(p==keg/relative and bottle.receipt(keg)<=ev.at,"unexpected_runtime")
        verified=bottle.verify(keg,[p],bottle.catalog()[name])
        return ev.path,verified[bottle.binary(p)]
    root=discovery.bundle(ev.path)
    require(root and root.parent in (Path("/Applications"),Path.home()/"Applications"),
            "unknown_local_client")
    meta=discovery.metadata(root,ev.at,extra=("CFBundleIdentifier",))
    exe=root/"Contents/MacOS"/meta["CFBundleExecutable"]
    require(p in (root,exe) and exe.parent==root/"Contents/MacOS" and exe.resolve(strict=True)==exe,
            "not_main")
    stamp=history_scope.fingerprint(str(exe),ev.at)
    key=studio.identity(str(root))
    require(studio.identity(str(exe))==key and meta["CFBundleIdentifier"]==key.split(":")[0],
            "bundle_identity")
    studio.run("/usr/sbin/spctl","--assess","--type","execute",str(root),timeout=4)
    browsers={"com.google.Chrome":"EQHXZ8M8AV","org.mozilla.firefox":"43AQ936H96",
              "com.microsoft.edgemac":"UBF8T346G9","com.brave.Browser":"KL8N8XSYF4"}
    team=browsers.get(meta["CFBundleIdentifier"])
    web=item["role"]=="web" and team and key.endswith("("+team+")")
    if not web:
        import service_policy
        require(service_policy.embedded_origin(exe,ev.host+":"+ev.port),"no_relationship")
    require(stamp==history_scope.fingerprint(str(exe),ev.at),"changed_binary")
    return key,stamp


def attest(ev,*,live=True):
    item=inventory()[(ev.host,ev.port)]
    key,stamp=client(ev,item)
    role="home_"+item["role"]
    return key,digest(stamp+json.dumps(item,sort_keys=True)),role,binding(ev.host,ev.port) if live else ""


def examine(row,armed,start,now,raw,snapshot,ext):
    import recovery,service_policy
    ev,=recovery.evidence(row,now,grant=True,snapshot=snapshot,local=True)
    require((ev.pid,ev.sender)==ext and ev.peer==ev.host,"wrong_sender")
    key,stamp,role,proof=attest(ev)
    rules=eligibility.decode(raw)
    for r in rules:
        if r["key"]==key:
            require(r["path"]==ev.path,"shared_key")
        if r["key"]==key or r["path"]==ev.path:
            require(not (r["type"]==3 and not r["action"] and
                         r.get("endpointPort") in ("*",ev.port,None)),"prior_choice")
    plan=eligibility.select(raw,ev,key,armed,now,grant=True,local=True)
    deny=next(r for r in rules if r["uuid"]==plan.uid)
    require(deny.get("protocol") in (None,0,6) and
            deny["creation"]["NS.time"]+eligibility.APPLE_EPOCH>=start,"unsupported_deny")
    return service_policy.Match(plan,key,stamp,role,proof)
