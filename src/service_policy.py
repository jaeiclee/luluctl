"""Local service provenance and review queue. No rule writes or model-selected targets."""
from dataclasses import dataclass
import json
import subprocess
from pathlib import Path
import plistlib
import re
from urllib.parse import urlsplit

import discovery
import eligibility
import events
import history_scope
from common import Problem,digest
from eligibility import require

FRESH_LIMIT=eligibility.FRESH-30
REGISTRIES = frozenset(("registry.npmjs.org","pypi.org","files.pythonhosted.org",
                        "rubygems.org","api.nuget.org","proxy.golang.org","repo.maven.apache.org",
                        "index.crates.io","static.crates.io"))
# Only purpose-bearing signed metadata, never an arbitrary link in a bundle.
FIELDS = {"SUFeedURL":"update","KSUpdateURL":"update","UpdateURL":"update",
          "APIBaseURL":"api","APIURL":"api","ServiceURL":"api",
          "LoginURL":"login","AuthURL":"login","OAuthIssuerURL":"login"}
INTENT = {"api":"api","apis":"api","auth":"login","login":"login","accounts":"login",
          "updates":"update","update":"update","download":"download","downloads":"download"}
EXCLUDED = re.compile(r"(?:^|[.-])(?:log[s]?|ingest|monitoring|tracking|events|reporting|"
                      r"beacon|diagnostics?|usage|error[s]?|collector|stats|traces?)(?:[.-]|$)")
SHARED = ("github.io","github.com","githubusercontent.com","amazonaws.com","cloudfront.net",
          "pages.dev","workers.dev","azurewebsites.net","appspot.com","vercel.app","netlify.app",
          "storage.googleapis.com","dropbox.com","discord.com","slack.com")


def host_ok(host):
    try:
        eligibility.endpoint(host+":443",grant=False)
        eligibility.endpoint(host+":443",grant=True)
        return (not EXCLUDED.search(host) and host==host.lower()
                and host.rsplit(".",1)[-1] not in ("local","lan","home","internal","localhost",
                                                    "arpa","corp","test","invalid","onion","example")
                and not any(host==d or host.endswith("."+d) for d in SHARED))
    except (Problem,TypeError):
        return False


def exact_url(value,host):
    if not isinstance(value,str) or len(value)>2048 or not value.isascii() or "\\" in value:
        return False
    try:
        url=urlsplit(value)
        return (url.scheme=="https" and url.netloc.lower() in (host,host+":443")
                and not eligibility.TRACKING.search(url.path) and not EXCLUDED.search(url.path.replace("/",".")))
    except ValueError:
        return False


def relation(host,info,entitlements,embedded):
    if not host_ok(host):
        return None
    if host in REGISTRIES:
        if info.get("LSApplicationCategoryType")=="public.app-category.developer-tools" or embedded:
            return "registry"
        return None
    if any(host.startswith(registry+".") for registry in REGISTRIES):
        return None
    for key,role in FIELDS.items():
        if exact_url(info.get(key),host):
            return role
    domains=entitlements.get("com.apple.developer.associated-domains",[])
    if isinstance(domains,list) and "webcredentials:"+host in domains:
        return "login"
    # Reverse-DNS alone is self-asserted. Also require the exact HTTPS origin
    # in the verified executable and a narrowly functional service label.
    name=info.get("CFBundleIdentifier","").lower().split(".")
    labels=host.split(".")
    if (embedded and len(name)>=3 and len(labels)>=3 and len(name[1])>=3
            and name[0] in ("com","org","net","io","dev","app","ai","co","me")
            and labels[-2:]==[name[1],name[0]]):
        return INTENT.get(labels[0])
    return None


def embedded_origin(binary,host):
    # The file was size-checked and fingerprinted. Read bounded chunks, not scripts or user settings.
    pattern=re.compile(rb"https://"+re.escape(host.encode("ascii"))+rb"(?::443)?(?:[/\x00?#\"\s])")
    with binary.open("rb") as f:
        tail=b""
        for _ in range(512):
            chunk=f.read(1024*1024)
            if not chunk:
                break
            data=tail+chunk
            if pattern.search(data):
                return True
            tail=data[-300:]
    return False


def provenance(path,host,at):
    import studio,decision
    require(host_ok(host),"untrusted_host")
    p=Path(path)
    root=discovery.bundle(path)
    require(p.resolve(strict=True)==p and p.lstat().st_ctime<=at+1,"changed_path")
    binary=p
    info={}
    entitlements={}
    if root:
        require(root.parent in (Path("/Applications"),Path.home()/"Applications"),"untrusted_install")
        info=discovery.metadata(root,at,extra=("CFBundleIdentifier",*FIELDS))
        binary=root/"Contents/MacOS"/info["CFBundleExecutable"]
        require(binary.resolve(strict=True)==binary and p in (root,binary)
                and binary.parent==root/"Contents/MacOS","not_main")
    else:
        require(p.is_relative_to("/opt/homebrew/Cellar") or p.is_relative_to("/usr/local/Cellar")
                or p.parent in (Path("/usr/local/bin"),Path.home()/".local/bin"),"untrusted_install")
    require(not binary.lstat().st_mode & 0o022 and binary.lstat().st_ctime<=at+1,"writable_or_changed")
    stamp=history_scope.fingerprint(str(binary),at)
    identity=studio.identity(path)
    if root:
        require(studio.identity(str(root))==identity and info["CFBundleIdentifier"]==identity.split(":")[0],
                "bundle_identity")
        # Gatekeeper assessment is read-only. An assessment failure always asks.
        studio.run("/usr/sbin/spctl","--assess","--type","execute",str(root),timeout=4)
        text=discovery.command("/usr/bin/codesign","-d","--entitlements",":-",str(root))
        if "<?xml" in text and "</plist>" in text:
            entitlements=plistlib.loads(text[text.index("<?xml"):text.index("</plist>")+8].encode())
    else:
        require(":Developer ID Application: " in identity,"publisher_unknown")
    role=relation(host,info,entitlements,False)
    if not role and (host in REGISTRIES or host.split(".")[0] in INTENT):
        role=relation(host,info,entitlements,embedded_origin(binary,host))
    require(role in decision.SERVICES,"no_relationship")
    require(stamp==history_scope.fingerprint(str(binary),at),"binary_changed")
    return identity,stamp,role


@dataclass(frozen=True,repr=False)
class Match:
    plan: eligibility.Plan
    identity: str
    fingerprint: str
    role: str
    binding: str = ""

    @property
    def proof(self):
        p=self.plan
        return digest(json.dumps([p.uid,p.ref,p.evidence.pid,p.evidence.path,
                                   self.identity,self.fingerprint,self.role,self.binding]))


def examine(row,armed,since,now,raw,snapshot,ext):
    """The monitor and the coordinator independently establish the same named deny."""
    import recovery
    require(since and armed and max(since,armed["since"])<=row["first"]<=now
            and now-row["first"]<eligibility.FRESH and row["target"]=="other","not_fresh")
    candidates=list(recovery.evidence(row,now,grant=True,snapshot=snapshot))
    if not candidates:
        import homelab
        return homelab.examine(row,armed,since,now,raw,snapshot,ext)
    ev,=candidates
    require((ev.pid,ev.sender)==ext and ev.port=="443","not_https")
    rules=eligibility.decode(raw)
    if ev.path.endswith("/Resources/Python.app"):
        import agent_work
        ev=agent_work.first_destination(row,ev,rules)
    # A numeric peer needs the exact name from a matching rule verdict,
    # possibly on a verified retry. A nearby timestamp alone is insufficient.
    host=ev.host
    require(host_ok(host),"unsupported_service")
    require(not any(r["path"]==ev.path and r.get("type")==3 and
                    (r.get("endpointAddr") in (host,"*") and r.get("endpointPort") in ("443","*"))
                    for r in rules),"prior_choice")
    import tasks
    task=tasks.match(ev,raw,armed,now,row)
    if task:
        return task
    require(any(r["path"]==ev.path and r.get("type")==4 and r["action"]==0
                and r.get("endpointAddr")==host and r.get("endpointPort")=="443"
                and not r["key"].startswith("/") for r in rules),"no_signed_rule")
    identity,stamp,role=provenance(ev.path,host,ev.at)
    key=identity
    require(not any(r["key"]==key and r["path"]!=ev.path for r in rules),"shared_key")
    plan=eligibility.select(raw,ev,key,armed,now,grant=True)
    deny=next(r for r in rules if r["uuid"]==plan.uid)
    require(deny.get("protocol") in (None,0,6) and
            deny["creation"]["NS.time"]+eligibility.APPLE_EPOCH>=since,"unsupported_deny")
    return Match(plan,identity,stamp,role)


def inspect(row,armed,since,now,raw=None,snapshot=None,ext=None):
    import review,studio
    try:
        if raw is None:
            raw=review.ARCHIVE.read_bytes()
        if snapshot is None:
            snapshot=events.snapshot(min(125,max(5,int(now-row["first"])+5)))
        return examine(row,armed,since,now,raw,snapshot,ext or studio.process(True))
    except (Problem,OSError,ValueError,TypeError,KeyError,AttributeError,OverflowError,
            IndexError,RuntimeError,plistlib.InvalidFileException,subprocess.SubprocessError):
        return None


def install(db):
    db.execute("""CREATE TABLE IF NOT EXISTS service_config(
        id INTEGER PRIMARY KEY CHECK(id=1), since REAL NOT NULL)""")
    db.execute("INSERT OR IGNORE INTO service_config VALUES(1,0)")
    db.execute("""CREATE TABLE IF NOT EXISTS service_seen(
        proof TEXT PRIMARY KEY, incident TEXT, created REAL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS service_latency(
        id TEXT PRIMARY KEY, review_ms INTEGER, notice_ms INTEGER, preflight_ms INTEGER,
        commit_ms INTEGER, total_ms INTEGER)""")
    db.execute("""CREATE TABLE IF NOT EXISTS service_queue(
        id TEXT PRIMARY KEY, proof TEXT, role TEXT, state TEXT, changed REAL)""")


def since(db):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='service_config'").fetchone():
        return 0
    return db.execute("SELECT since FROM service_config WHERE id=1").fetchone()[0]


def assess(db,row,signal,context,now):
    if (signal not in ("functional","unknown","numeric","mixed") or row["apple"]!="off"
            or (context and context["state"] not in ("known","new","moved"))):
        return None
    start=since(db)
    if not start or row["first"]<start:
        return None
    import recovery
    match=inspect(row,recovery.active(db),start,now)
    if (signal=="mixed" and (not match or match.role!="task_get")) or (match and match.role=="task_get" and context):
        return None
    if context and context["state"]=="moved" and not (
            match and match.binding and match.plan.key==match.plan.evidence.path):
        return None
    return match


def queue(db,row,match,now):
    if not 0<since(db)<=row["first"] or now-row["first"]>=FRESH_LIMIT:
        return False
    if db.execute("SELECT 1 FROM repairs WHERE ref=?",(match.plan.ref,)).fetchone():
        return False
    if db.execute("""SELECT 1 FROM routing q JOIN remembered m USING(scope)
                     WHERE q.id=?""",(row["id"],)).fetchone():
        return False
    db.execute("INSERT INTO service_queue VALUES(?,?,?,'pending',?)",
               (row["id"],match.proof,match.role,now))
    return True

def fold_repeat(db,ident,match,now):
    """The first numeric peer and DNS retry can resolve to the same signed deny."""
    import spool
    with spool.transaction(db):
        db.execute("DELETE FROM service_seen WHERE created<?",(now-eligibility.FRESH,))
        existing=db.execute("""SELECT q.state,d.outcome FROM service_seen s
            JOIN routing q ON s.incident=q.id JOIN decisions d ON d.id=q.id
            WHERE s.proof=? AND s.incident!=?""",(match.proof,ident)).fetchone()
        if not existing:
            db.execute("INSERT OR IGNORE INTO service_seen VALUES(?,?,?)",(match.proof,ident,now))
            return False
        if (existing["state"] not in ("service_pending","recovery","ask","sending","question")
                or existing["outcome"] not in ("service_pending","notify")):
            return False
        if not db.execute("UPDATE routing SET state='quiet',changed=? WHERE id=? AND state='reviewing'",
                          (now,ident)).rowcount:
            return False
        db.execute("UPDATE decisions SET outcome='service_repeat',changed=? WHERE id=?",(now,ident))
        db.execute("UPDATE incidents SET status='quiet' WHERE id=?",(ident,))
        db.execute("UPDATE reviews SET done=1,dm='quiet',apple='off' WHERE id=?",(ident,))
        return True
