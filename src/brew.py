"""Homebrew path succession. No package operations, network fetches or model decisions."""
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import time

import bottle
from common import Problem, digest, emit
import eligibility
from eligibility import require
import history_scope
import monitor
import permits
import recovery
import review
import spool
import studio
import triage

TABLES="""CREATE TABLE IF NOT EXISTS brew_settings(
 id INTEGER PRIMARY KEY CHECK(id=1), enabled INTEGER, enrolled REAL, registry TEXT, checked REAL, report TEXT);
INSERT OR IGNORE INTO brew_settings VALUES(1,0,0,'{}',0,'{}');
CREATE TABLE IF NOT EXISTS brew_excluded(name TEXT PRIMARY KEY, reason TEXT);
CREATE TABLE IF NOT EXISTS brew_history(
 ref TEXT PRIMARY KEY, created REAL, packages TEXT, state TEXT, added INTEGER, retired INTEGER);"""


def state(db):
    row=db.execute("SELECT * FROM brew_settings WHERE id=1").fetchone()
    return dict(enabled=bool(row["enabled"]),enrolled=row["enrolled"],registry=json.loads(row["registry"]))


def token(r):
    return digest(json.dumps([eligibility.token(r),r["action"],r["type"]]))


def policy(rules,path):
    """Only exact path permissions with reproducible endpoint semantics."""
    group=[]
    for r in rules:
        p=r["path"]
        if r["isDisabled"]:
            continue
        if (p=="*" or (p.endswith("/*") and path.startswith(p[:-1])) or r.get("scope")==2):
            raise Problem("broader_rule")
        if path not in (p,r["key"]):
            continue
        require(p==r["key"]==path and eligibility.permanent(r) and r.get("protocol") in (None,0)
                and r["type"] in (3,4) and r.get("scope") in (1,None)
                and (not r["action"] or r["type"]==3),"unsupported_rule")
        host,port=r["endpointAddr"],r["endpointPort"]
        if (host,port)!=("*","*"):
            require(permits.scope(r) in ("domain","local_ip","public_ip")
                    and re.fullmatch(r"[a-zA-Z0-9.:_-]{1,253}",host) and not host.startswith("-")
                    and re.fullmatch(r"[1-9][0-9]{0,4}",port) and int(port)<=65535,"unsupported_endpoint")
        else:
            require(r["action"]==1,"blanket_deny")
        group.append(r)
    scopes={(r["endpointAddr"].lower(),r["endpointPort"]) for r in group}
    require(len(scopes)==len(group) and len(group)<=16,"ambiguous_policy")
    return group


def enroll(rules,history):
    registry={}
    skipped={}
    for r in rules:
        path=r["path"]
        if (not r["action"] or r["isDisabled"] or not path.startswith(str(bottle.CELLAR)+"/")
                or r["key"]!=path or "*" in path):
            continue
        p=Path(path)
        name=p.relative_to(bottle.CELLAR).parts[0]
        try:
            keg=bottle.current(name)
            require(p.is_relative_to(keg),"inactive_version")
            installed=bottle.receipt(keg)
            item=history["files"].get(digest(path))
            require(item and item["root"]==digest(str(keg.parent)) and
                    history_scope.fingerprint(p,time.time())==item["sha256"],"not_reviewed")
            scope=policy(rules,path)
            config=registry.setdefault(name,dict(version=keg.name,installed=installed,items={}))
            config["items"][digest(path)]=[token(a) for a in scope]
        except Problem as exc:
            skipped[name]=str(exc)
        except Exception:
            skipped[name]="unverified"
    for name in skipped:
        registry.pop(name,None)
    require(registry,"no_reviewed_formulae")
    return registry,skipped


@dataclass(repr=False)
class Move:
    name: str
    keg: Path
    installed: int
    files: list
    steps: list
    hashes: dict


def check_formula(name,binding,rules,history,catalog,enrolled,*,audit=False):
    keg=bottle.current(name)
    old=keg.parent/binding["version"]
    installed=bottle.receipt(keg)
    if not audit:
        require(bottle.version(keg.name)>bottle.version(binding["version"]),"not_upgrade")
        require(installed>binding["installed"] and installed>=int(enrolled),"stale_install")
    paths={digest(r["path"]):r["path"] for r in rules if r["action"] and not r["isDisabled"]}
    files=[]
    adds=[]; retire=[]
    for key,frozen in binding["items"].items():
        require(key in paths,"approval_removed")
        src=Path(paths[key])
        require(src.is_relative_to(old) and ".." not in src.parts,"source_mismatch")
        source=policy(rules,str(src))
        require([token(r) for r in source]==frozen and any(r["action"] for r in source),"policy_changed")
        evidence=history["files"].get(key)
        require(evidence and evidence["root"]==digest(str(keg.parent)) and
                evidence["name"]==digest(src.name),"missing_review")
        if os.path.lexists(src):
            require(history_scope.fingerprint(src,time.time())==evidence["sha256"],"old_file_changed")
        dest=keg/src.relative_to(old)
        require(dest.resolve(strict=True)==dest,"redirected_binary")
        files.append((src,dest))
        if audit:
            require(src==dest,"not_current")
            continue
        # Never merge with another identity, a manual decision or unknown history.
        require(not any(r["isDisabled"] and str(dest) in (r["path"],r["key"]) for r in rules),
                "previous_target")
        existing=policy(rules,str(dest))
        deny={(r["endpointAddr"],r["endpointPort"]) for r in source if not r["action"]}
        allow={(r["endpointAddr"],r["endpointPort"]) for r in source if r["action"]}
        for r in existing:
            endpoint=(r["endpointAddr"],r["endpointPort"])
            require(not r["action"] and r["type"]==4,"target_has_policy")
            if endpoint in deny:
                continue
            created=r["creation"]["NS.time"]+eligibility.APPLE_EPOCH
            require(installed<=created<=time.time() and time.time()-created<eligibility.FRESH
                    and (endpoint in allow or ("*","*") in allow)
                    and not eligibility.TRACKING.search(endpoint[0]),"protected_block")
            retire.append(r)
        for r in source:
            ep=(r["endpointAddr"],r["endpointPort"])
            if not r["action"] and any((t["endpointAddr"],t["endpointPort"])==ep for t in existing):
                continue
            adds.append((r["action"],str(dest),*ep))
            if r["action"]:
                retire.append(r)
    require(0<len(files)<=8 and len(set(files))==len(files),"invalid_binding")
    hashes=bottle.verify(keg,[d for _,d in files],catalog[name])
    steps=[["add","--key",p,"--path",p,"--action","allow" if action else "block",
            "--addr",host,"--port",port,"--match","exact"] for action,p,host,port in sorted(adds)]
    steps.extend(["disable","--key",r["key"],"--uuid",r["uuid"]] for r in retire)
    return Move(name,keg,installed,files,steps,hashes)


def detect(cfg):
    changes={}
    for name,binding in cfg["registry"].items():
        try:
            new=bottle.current(name).name
            if new!=binding["version"]:
                changes[name]=new
        except Exception:
            changes[name]="unavailable"
    return changes


def review_changes(cfg,names,raw,history):
    rules=eligibility.decode(raw)
    catalog=bottle.catalog()
    approved=[]; report={}
    for name in names:
        try:
            binding=cfg["registry"][name]
            audit=bottle.current(name).name==binding["version"]
            move=check_formula(name,binding,rules,history,catalog,cfg["enrolled"],audit=audit)
            if not audit:
                approved.append(move)
            report[name]="verified_current" if audit else "verified_upgrade"
        except Problem as exc:
            report[name]=str(exc)
        except (FileNotFoundError,KeyError):
            report[name]="missing_evidence"
        except Exception:
            report[name]="unverified"
    return approved,report


def publish(db,moves,raw,cfg,history):
    # Update both the file fingerprints and rule UUID bindings for the next upgrade.
    rules=eligibility.decode(raw)
    require(history_scope.read()==history and state(db)==cfg,"binding_changed")
    for m in moves:
        items={}
        for src,dest in m.files:
            item=history["files"].pop(digest(str(src)))
            item["sha256"]=m.hashes[bottle.binary(dest)]
            history["files"][digest(str(dest))]=item
            source=[r for r in rules if r["key"]==str(src) and not r["isDisabled"]]
            require(not any(r["action"] for r in source),"old_permission_active")
            scope=policy(rules,str(dest))
            items[digest(str(dest))]=[token(r) for r in scope]
        cfg["registry"][m.name]=dict(version=m.keg.name,installed=m.installed,items=items)
    monitor.atomic(history_scope.location(),json.dumps(history,sort_keys=True))
    db.execute("UPDATE brew_settings SET registry=? WHERE id=1",(json.dumps(cfg["registry"]),))


def register_formula(name,db):
    require(name and not state(db)["registry"],"enroll_before_enable")
    keg=bottle.current(name)
    bottle.receipt(keg)
    rules=eligibility.decode(review.ARCHIVE.read_bytes())
    paths=sorted({Path(r["path"]) for r in rules if r["path"]==r["key"] and
                  r["action"] and not r.get("isDisabled") and Path(r["path"]).is_relative_to(keg)})
    require(paths,"no_existing_permits")
    for p in paths:
        policy(rules,str(p))
    hashes=bottle.verify(keg,paths,bottle.catalog()[name])
    history=history_scope.read() or dict(version=1,roots=[],files={})
    root=digest(str(keg.parent))
    if root not in history["roots"]:
        history["roots"].append(root)
    for p in paths:
        stamp=history_scope.fingerprint(p,time.time())
        require(stamp==hashes[bottle.binary(p)],"binary_changed")
        history["files"][digest(str(p))]=dict(root=root,name=digest(p.name),role="developer",
                                              basis="permit",sha256=stamp)
    monitor.atomic(history_scope.location(),json.dumps(history,sort_keys=True))
    emit(kind="brew_enrolled",formula=name,paths=len(paths),firewall_changed=False)


def command(action,formula=None):
    recovery.installed()
    with spool.connect(triage.STATE,"desktop") as db:
        db.executescript(TABLES)
        if action=="enroll":
            with spool.transaction(db):
                return register_formula(formula,db)
        require(formula is None,"unexpected_formula")
        if action=="enable":
            require(recovery.active(db),"recovery_not_armed")
            studio.health()
            history=history_scope.read()
            require(history,"no_review_history")
            cfg=state(db)
            if not cfg["registry"]:
                registry,skipped=enroll(eligibility.decode(review.ARCHIVE.read_bytes()),history)
                bottle.catalog()
                with spool.transaction(db):
                    require(not state(db)["registry"],"already_enrolled")
                    db.executemany("INSERT INTO brew_excluded VALUES(?,?)",skipped.items())
                    db.execute("UPDATE brew_settings SET enabled=1,enrolled=?,registry=? WHERE id=1",
                               (time.time(),json.dumps(registry)))
            else:
                db.execute("UPDATE brew_settings SET enabled=1")
        if action=="off":
            with spool.transaction(db):
                require(not db.execute("SELECT 1 FROM brew_history WHERE state='applying'").fetchone(),
                        "write_in_progress")
                db.execute("UPDATE brew_settings SET enabled=0")
        cfg=state(db)
        if action=="check":
            _,report=review_changes(cfg,cfg["registry"],review.ARCHIVE.read_bytes(),history_scope.read())
            emit(kind="brew_check",checks=report)
            return
        last=db.execute("SELECT checked,report FROM brew_settings").fetchone()
        audit=[dict(r) for r in db.execute("SELECT created,packages,state,added,retired FROM brew_history ORDER BY created DESC LIMIT 15")]
        emit(kind="brew_updates",enabled=cfg["enabled"],armed=bool(recovery.active(db)),
             paths=sum(len(b["items"]) for b in cfg["registry"].values()),
             packages={n:b["version"] for n,b in cfg["registry"].items()},pending=detect(cfg),
             excluded=dict(db.execute("SELECT name,reason FROM brew_excluded")),checked=last["checked"],report=json.loads(last["report"]),history=audit)
