#!/usr/bin/python3 -IS
"""Standalone macOS helper. Only stdlib, no project imports, no CLI arguments.
The caller selects existing rule UUIDs or same-formula version transitions.
Only serve() can reach the system archive. render() also runs unprivileged.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time
import uuid

INFO = Path("/Applications/LuLu.app/Contents/Info.plist")
ARCHIVE = Path("/Library/Objective-See/LuLu/rules.plist")
BASE = Path("/private/var/db/luluctl")
CELLAR = Path("/opt/homebrew/Cellar")
EXT = "com.objective-see.lulu.extension"
EPOCH = 978307200
UID = plistlib.UID


def check(ok):
    if not ok:
        raise ValueError("writer_refused")


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Archive:
    def __init__(self, raw, stamp, seed):
        self.data = plistlib.loads(raw)
        self.objects = self.data["$objects"]
        check(self.data["$archiver"] == "NSKeyedArchiver" and self.objects[0] == "$null")
        self.root = self.get(self.data["$top"]["root"])
        self.groups = self.mapping(self.root)
        self.stamp = stamp
        self.seed = uuid.UUID(seed).int
        self.rules = {}
        for key, entry in self.groups.items():
            for ref in self.mapping(entry)["rules"]["NS.objects"]:
                node = self.get(ref)
                rule = {k: self.get(v) for k,v in node.items()}
                check(rule["key"] == key and rule["uuid"] not in self.rules)
                self.rules[rule["uuid"]] = (node, rule)

    def get(self, ref):
        if isinstance(ref, UID):
            return self.objects[int(ref)] if int(ref) else None
        return ref

    def mapping(self, node):
        keys = node["NS.keys"]
        pairs = {self.get(k): self.get(v) for k,v in zip(keys, node["NS.objects"])}
        check(len(pairs) == len(keys) == len(node["NS.objects"]))
        return pairs

    def put(self, obj):
        self.objects.append(obj)
        return UID(len(self.objects)-1)

    def kind(self, name):
        for i,obj in enumerate(self.objects):
            if isinstance(obj,dict) and obj.get("$classname") == name:
                return UID(i)
        bases = [name] + ([name.replace("Mutable","")] if "Mutable" in name else [])
        return self.put({"$classname":name, "$classes":bases+["NSObject"]})

    def add(self, key, path, host, port, action, source=None):
        if key not in self.groups:
            check(key == path)
            entry = {"$class":self.kind("NSMutableDictionary"),
                     "NS.keys":[self.put("rules"),self.put("paths")],
                     "NS.objects":[self.put({"$class":self.kind("NSMutableArray"),"NS.objects":[]}),
                                   self.put({"$class":self.kind("NSMutableSet"),"NS.objects":[self.put(path)]})]}
            self.root["NS.keys"].append(self.put(key))
            self.root["NS.objects"].append(self.put(entry))
            self.groups[key] = entry
        fields = self.mapping(self.groups[key])
        if "paths" in fields:
            check(path in [self.get(x) for x in fields["paths"]["NS.objects"]])
        self.seed += 1
        ident = str(uuid.UUID(int=self.seed)).upper()
        check(ident not in self.rules)
        node = {k:UID(0) for k in ("expiration","pid","isDisabled","csInfo")}
        if source:
            node["csInfo"] = source.get("csInfo",UID(0))
        node.update({"$class":self.kind("Rule"),"uuid":self.put(ident),
                     "creation":self.put({"$class":self.kind("NSDate"),"NS.time":self.stamp-EPOCH}),
                     "key":self.put(key),"path":self.put(path),"name":self.put(Path(path).name),
                     "type":self.put(3),"action":self.put(action),"scope":self.put(1),
                     "isEndpointAddrRegex":self.put(0),"endpointAddr":self.put(host),
                     "endpointHost":UID(0) if host=="*" else self.put(host),"endpointPort":self.put(port)})
        fields["rules"]["NS.objects"].append(self.put(node))

    @staticmethod
    def endpoint(r):
        check(not r.get("isDisabled") and r.get("pid") is None and r.get("expiration") is None
              and r.get("scope") in (None,1) and r.get("protocol") in (None,0)
              and r.get("isEndpointAddrRegex")==0 and r.get("endpointHost") in (None,r["endpointAddr"]))
        host,port = r["endpointAddr"],r["endpointPort"]
        if (host,port)!=("*","*"):
            check(re.fullmatch(r"[A-Za-z0-9.:_-]{1,253}",host) and
                  re.fullmatch("[1-9][0-9]{0,4}",port) and int(port)<=65535)
        return host,port

    def passive(self, r, lifetime):
        check(r["type"]==4 and r["action"]==0 and self.endpoint(r)!=("*","*")
              and 0 <= self.stamp-EPOCH-r["creation"]["NS.time"] < lifetime)

    def change(self, ident, grant):
        node,r = self.rules[ident]
        self.passive(r,900 if grant else 120)
        key,path = r["key"],r["path"]
        check(path.startswith("/") and "*" not in path and key and
              (not key.startswith(("/","*","-")) or (grant and key==path and path.startswith(str(CELLAR)+"/"))))
        host,port = self.endpoint(r)
        covered = False
        for _,other in self.rules.values():
            p = other["path"]
            same = other["key"]==key
            if other is r or other.get("isDisabled"):
                continue
            if not (same or p in (path,"*") or other.get("scope")==2 or
                    (p.endswith("/*") and path.startswith(p[:-1]))):
                continue
            if other.get("endpointPort") not in (None,"*",port):
                continue
            if not other["action"]:
                check(other.get("isEndpointAddrRegex")==0 and
                      (other.get("endpointAddr") or "*").lower() not in ("*",host.lower(),"0.0.0.0/0","::/0")
                      and (other.get("endpointHost") or "").lower()!=host.lower())
            elif same and p==path and other["type"]==3 and other.get("endpointAddr") in ("*",host):
                self.endpoint(other)
                covered = True
        if grant:
            check(not covered)
            self.add(key,path,host,port,1,node)
        else:
            check(covered)
            node["isDisabled"] = self.put(1)

    def move(self, src, dest):
        a,b = [Path(v).relative_to(CELLAR).parts for v in (src,dest)]
        check(len(a)==len(b) and len(a)>=3 and a[0]==b[0] and a[2:]==b[2:])
        def version(name):
            check(re.fullmatch(r"[0-9]+(?:[.][0-9]+){1,4}(?:_[0-9]+)?",name))
            text,_,revision=name.partition("_")
            return tuple(map(int,text.split("."))),int(revision or "0")
        check(version(b[1])>version(a[1]) and re.fullmatch(r"[a-z0-9][a-z0-9+@._-]{0,62}",a[0]))
        for value,parts in ((src,a),(dest,b)):
            check(str(CELLAR.joinpath(*parts))==value and ".." not in parts and "*" not in value
                  and re.fullmatch(r"[A-Za-z0-9_+.@-]+",parts[1]))
        source, target = {}, {}
        for node,r in self.rules.values():
            p = r["path"]
            if not r.get("isDisabled"):
                check(p!="*" and r.get("scope")!=2 and not (p.endswith("/*") and dest.startswith(p[:-1])))
            if src not in (p,r["key"]) and dest not in (p,r["key"]):
                continue
            check(p==r["key"])
            if p==src and r.get("isDisabled"):
                continue
            ep = self.endpoint(r)
            table = source if p==src else target
            check(ep not in table and r["type"] in (3,4) and r["action"] in (0,1))
            table[ep] = node,r
        permits = {ep for ep,(_,r) in source.items() if r["action"]}
        check(permits and len(source)<=16)
        for ep,(node,r) in target.items():
            check(r["type"]==4 and not r["action"])
            if ep in source and ep not in permits:
                continue
            self.passive(r,120)
            check(ep in permits or ("*","*") in permits)
            node["isDisabled"] = self.put(1)
        for ep,(node,r) in sorted(source.items(),key=lambda pair:pair[1][1]["action"]):
            if r["action"]:
                check(r["type"]==3)
                node["isDisabled"] = self.put(1)
            elif ep in target:
                continue
            self.add(dest,dest,*ep,r["action"])


def render(raw, job):
    check(set(job)=={"op","items","before","stamp","seed","pid"} and sha(raw)==job["before"])
    items = job["items"]
    check(isinstance(items,list) and 1<=len(items)<=8 and type(job["stamp"]) is float)
    archive = Archive(raw,job["stamp"],job["seed"])
    used = set()
    for item in items:
        if job["op"]=="migrate":
            check(isinstance(item,list) and len(item)==2 and not used.intersection(item))
            archive.move(*item)
            used.update(item)
        else:
            check(job["op"] in ("grant","restore") and item not in used)
            archive.change(item,job["op"]=="grant")
            used.add(item)
    return plistlib.dumps(archive.data,fmt=plistlib.FMT_BINARY)


def safe(path, folder=False):
    st = path.lstat()
    check((stat.S_ISDIR(st.st_mode) if folder else stat.S_ISREG(st.st_mode) and st.st_nlink==1)
          and st.st_uid==0 and not st.st_mode & 0o022)
    return st


def command(*args):
    return subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                          timeout=4,check=True,env={"PATH":"/usr/bin:/bin","LC_ALL":"C"}).stdout.decode().strip()


def extension():
    pid = int(command("/usr/bin/pgrep","-x",EXT))
    path = command("/bin/ps","-o","comm=","-p",str(pid))
    check(pid>1 and re.fullmatch(r"/Library/SystemExtensions/[a-fA-F0-9-]{36}/"+
          re.escape(EXT+".systemextension/Contents/MacOS/"+EXT),path))
    command("/usr/bin/codesign","--verify","--strict",
            '-R=anchor apple generic and identifier "'+EXT+'" and certificate leaf[subject.OU] = "VBG97UB4TA"',path)
    return pid


def store(raw, after, st):
    backup = BASE / ("before-"+sha(raw)+".plist")
    with backup.open("xb") as f:
        os.fchmod(f.fileno(),0o600)
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    with tempfile.NamedTemporaryFile(dir=ARCHIVE.parent,delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(after)
            f.flush()
            os.fchown(f.fileno(),st.st_uid,st.st_gid)
            os.fchmod(f.fileno(),stat.S_IMODE(st.st_mode))
            os.fsync(f.fileno())
            check(safe(ARCHIVE).st_ino==st.st_ino and ARCHIVE.read_bytes()==raw)
            os.replace(tmp,ARCHIVE)
        finally:
            tmp.unlink(missing_ok=True)
    check(ARCHIVE.read_bytes()==after)


def restart_window(last,now):
    # Keep the scalar lock compatible with previously installed writers. Old
    # installations have no window file. Honor their outstanding minute.
    path=BASE/"restart-window"
    if not path.exists():
        check(now-last>=60)
        return []
    safe(path)
    check(path.stat().st_size<=256)
    stamps=json.loads(path.read_bytes())
    check(type(stamps) is list and 1<=len(stamps)<=3 and
          all(type(t) in (int,float) and 0<t<=now for t in stamps) and stamps==sorted(stamps))
    if stamps[-1]!=last:
        # Interrupted metadata update or an older writer: wait a full window.
        check(now-max(last,stamps[-1])>=60)
        return []
    recent=[t for t in stamps if now-t<60]
    check(now-last>=10 and len(recent)<3)
    return recent


def serve():
    check(len(sys.argv)==1 and os.geteuid()==0 and sys.flags.isolated and sys.flags.no_site)
    os.umask(0o077)
    os.chdir("/")
    safe(BASE,True)
    check(int(os.environ["SUDO_UID"])==int((BASE/"owner").read_text())>0)
    signal.alarm(30)
    data = sys.stdin.buffer.read(32769)
    check(len(data)<=32768)
    request = json.loads(data)
    if request=={"check":1}:
        print("ready")
        return
    job = request["job"]
    check(set(request)=={"job","after"} and type(job["pid"]) is int)
    with (BASE/"lock").open("a+") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        lock.seek(0)
        recent=restart_window(float(lock.read() or "0"),time.time())
        for p in (ARCHIVE.parent.parent,ARCHIVE.parent):
            safe(p,True)
        st = safe(ARCHIVE)
        check(st.st_size<=32*1024*1024)
        prefs = ARCHIVE.with_name("preferences.plist")
        check(safe(prefs).st_size<=4*1024*1024)
        config = plistlib.loads(prefs.read_bytes())
        check(all(config.get(k)==1 for k in ("passiveMode","passiveModeAction","passiveModeRules"))
              and not any(config.get(k) for k in ("currentProfile","blockMode","useBlockList"))
              and not (ARCHIVE.parent/"Profiles").exists())
        info = INFO
        check(info.resolve(strict=True)==info and info.is_file() and info.stat().st_size<=4*1024*1024)
        check(plistlib.loads(info.read_bytes())["CFBundleShortVersionString"]=="4.6.0")
        raw = ARCHIVE.read_bytes()
        after = render(raw,job)
        check(sha(after)==request["after"] and extension()==job["pid"] and 0<=time.time()-job["stamp"]<30)
        # Every possible batch must leave the GUI's archive reader stopped.
        gui=subprocess.run(["/usr/bin/pgrep","-x","LuLu"],stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL,timeout=3,env={"LC_ALL":"C"})
        check(gui.returncode==1)
        stamp=time.time()
        with tempfile.NamedTemporaryFile(dir=BASE,delete=False) as f:
            tmp=Path(f.name)
            try:
                f.write(json.dumps(recent+[stamp]).encode())
                f.flush()
                os.fsync(f.fileno())
                os.replace(tmp,BASE/"restart-window")
            finally:
                tmp.unlink(missing_ok=True)
        lock.seek(0)
        lock.truncate()
        lock.write(str(stamp))
        lock.flush()
        os.fsync(lock.fileno())
        store(raw,after,st)
        check(extension()==job["pid"])
        os.kill(job["pid"],signal.SIGTERM)
        for _ in range(60):
            time.sleep(.25)
            try:
                if extension()!=job["pid"]:
                    print("committed")
                    return
            except (ValueError,subprocess.SubprocessError):
                pass
        raise ValueError("restart_unconfirmed")


if __name__=="__main__":
    try:
        serve()
    except Exception:
        sys.exit("writer_refused")
