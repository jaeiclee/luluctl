"""Recognize an existing owner grant. LuLu enforces it before any model runs."""
import json
import plistlib
import time

from common import Problem, digest
import eligibility
import events
import review
import spool

PORT = "443"


def approval(rules,node,host,key):
    """Only an explicit active path + endpoint grant, never a guessed destination."""
    matches=[]
    for r in rules:
        if r.get("isDisabled"):
            continue
        path=r.get("path","")
        exact=path==node and r.get("key")==key
        related=(path==node or r.get("key")==key or path=="*" or r.get("scope")==2
                 or (path.endswith("/*") and node.startswith(path[:-1])))
        if not related or r.get("endpointPort") not in (PORT,None,"*"):
            continue
        if r.get("isEndpointAddrRegex"):
            return None
        if r.get("endpointAddr") not in (host,None,"*") and r.get("endpointHost")!=host:
            continue
        if (not exact or r.get("endpointAddr")!=host or r.get("endpointPort")!=PORT
                or not eligibility.permanent(r) or r.get("protocol") not in (None,0)):
            return None
        matches.append(r)
    if [(r.get("type"),r.get("action")) for r in matches] not in ([(3,1)],[(4,0),(3,1)]):
        return None
    return matches[-1] if matches[-1].get("scope")==1 else None


def named_block(row,raw,now,node,host):
    """Require the original LuLu record, not a nearby rule's timestamp or IP."""
    keys={e.key for e in events.parse(raw,now) if e.app==digest(node) and e.at==row["first"]
          and digest("incident:"+e.key)==row["id"]}
    for line in raw.splitlines():
        record=json.loads(line)
        msg=events.MESSAGE.fullmatch(record.get("eventMessage",""))
        if not msg or msg[1]!=node:
            continue
        key=digest(f"{record['bootUUID']}:{record['machTimestamp']}:{digest(node)}")
        if key not in keys:
            continue
        if msg[3]=="(null)":
            return msg[2]==host+":"+PORT
        rule=events.RULE.fullmatch(msg[3])
        return bool(rule and rule.groups()==(node,host,PORT,"4")
                    and events.consistent(msg[2],host,PORT))
    return False


def resolved(db,row):
    # Only stale questions whose original block predates the actual approval.
    # A block after approval is evidence of a problem and stays visible.
    try:
        before=review.ARCHIVE.read_bytes()
        rules=eligibility.decode(before)
        candidates=[r for r in rules if r.get("type")==3 and r["action"]==1
                    and r.get("endpointPort")==PORT and digest(r["path"])==row["app"]
                    and row["first"]<r.get("creation",{}).get("NS.time",0)+eligibility.APPLE_EPOCH]
        if len(candidates)!=1:
            return False
        candidate=candidates[0]
        node,host,key=candidate["path"],candidate["endpointAddr"],candidate["key"]
        if key!=node:
            import studio
            if key!=studio.identity(node):
                return False
        eligibility.endpoint(host+":"+PORT)
        grant=approval(rules,node,host,key)
        now=time.time()
        if not grant or not row["first"]<grant["creation"]["NS.time"]+eligibility.APPLE_EPOCH<=now:
            return False
        if not 0<=now-row["first"]<spool.BACKFILL:
            return False
        raw=events.snapshot(min(125,int(now-row["first"])+5))
        if not named_block(row,raw,time.time(),node,host) or review.ARCHIVE.read_bytes()!=before:
            return False
    except (OSError,Problem,KeyError,ValueError,TypeError,AttributeError,plistlib.InvalidFileException):
        return False
    with spool.transaction(db):
        ident=row["id"]
        changed=db.execute("""UPDATE routing SET state='quiet',changed=?
          WHERE id=? AND state='reviewing' AND EXISTS (
          SELECT 1 FROM incidents WHERE id=? AND total=1 AND first=last AND first=?)""",
          (time.time(),ident,ident,row["first"])).rowcount
        if changed:
            db.execute("UPDATE decisions SET outcome='already_allowed',changed=? WHERE id=?",(time.time(),ident))
            db.execute("UPDATE reviews SET done=1,dm='quiet',apple='off' WHERE id=?",(ident,))
            db.execute("UPDATE incidents SET status='quiet' WHERE id=?",(ident,))
        return bool(changed)
