"""Hashed local evidence for reviewed directories. No rule edits or model access."""
import hashlib
import json
import os
from pathlib import Path
import plistlib
import stat
import time

from common import Problem, digest

ROLES = {
    "backup":"백업", "storage":"저장소 동기화", "network":"서버 모니터링", "runtime":"공유 실행 환경",
    "assistant":"AI 도구", "browser":"브라우저 자동화", "developer":"개발 도구",
}
BASIS = {"traffic":"점검 당시 통신 확인", "job":"서비스 등록 확인",
         "permit":"개별 허용 이력", "tool":"설치된 도구의 네트워크 기능"}
FLAGS = {"new":"점검한 폴더에 처음 나타난 실행 파일입니다. 용도와 출처를 확인하세요.",
         "moved":"기존 도구와 이름은 같지만 경로가 달라졌습니다. 업데이트 여부를 확인하세요.",
         "changed":"같은 경로의 파일이 바뀌었습니다. 설치 출처와 업데이트 여부를 확인하세요.",
         "unverified":"기존 파일과 동일한지 확인하지 못했습니다. 출처를 확인하세요.",
         "invalid":"폴더 검토 기록을 읽을 수 없어 이전 판정을 적용하지 않았습니다."}


def location():
    import triage
    return triage.STATE / "folder-evidence.json"


def read():
    path=location()
    try:
        st=path.lstat()
    except FileNotFoundError:
        return None
    if (not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode & 0o077
            or st.st_nlink!=1 or st.st_size>524288):
        raise ValueError
    data=json.loads(path.read_text())
    if (not isinstance(data,dict) or data.get("version")!=1 or not isinstance(data.get("roots"),list)
            or not isinstance(data.get("files"),dict) or not all(isinstance(x,str) for x in data["roots"])):
        raise ValueError
    return data


def fingerprint(path,at):
    p=Path(path)
    if not p.is_absolute() or p.resolve(strict=True)!=p:
        raise ValueError
    if p.name.endswith(".app") and p.is_dir():
        info=p/"Contents/Info.plist"
        if info.resolve()!=info or not info.is_file() or info.stat().st_size>2097152:
            raise ValueError
        executable=plistlib.loads(info.read_bytes())["CFBundleExecutable"]
        if not isinstance(executable,str) or "/" in executable or executable in ("",".",".."):
            raise ValueError
        p=p/"Contents/MacOS"/executable
    if p.resolve(strict=True)!=p or not p.is_file():
        raise ValueError
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_size>512*1024**2 or st.st_mtime>at
                or not st.st_mode & 0o111):
            raise ValueError
        h=hashlib.sha256()
        while chunk:=f.read(1024*1024):
            h.update(chunk)
            if f.tell()>st.st_size:
                raise ValueError
        # Reading a binary may update atime. Compare identity and mutation
        # metadata at nanosecond precision, excluding that read side effect.
        def stamp(info):
            return (info.st_dev,info.st_ino,info.st_size,info.st_mode,info.st_uid,info.st_gid,
                    info.st_mtime_ns,info.st_ctime_ns)
        if stamp(os.fstat(fd))!=stamp(st) or stamp(p.lstat())!=stamp(st):
            raise ValueError
    return h.hexdigest()


def inspect(path,at=None):
    try:
        data=read()
        if not data or not isinstance(path,str) or not path.startswith("/"):
            return None
        p=Path(path)
        root=next((digest(str(x)) for x in [p,*p.parents] if digest(str(x)) in data["roots"]),None)
        if not root:
            return None
        item=data["files"].get(digest(path))
        if not item:
            moved=any(r["root"]==root and r["name"]==digest(p.name) for r in data["files"].values())
            return {"state":"moved" if moved else "new"}
        if item["root"]!=root or item["role"] not in ROLES or item["basis"] not in BASIS:
            raise ValueError
        try:
            same=fingerprint(path,at if at is not None else time.time())==item["sha256"]
        except (OSError,ValueError,RuntimeError,KeyError,TypeError,plistlib.InvalidFileException):
            return {"state":"unverified"}
        if not same:
            return {"state":"changed"}
        return dict(state="known",role=item["role"],basis=item["basis"])
    except (OSError,ValueError,TypeError,KeyError,RecursionError):
        return {"state":"invalid"}


def description(item):
    if item["state"]!="known":
        return FLAGS[item["state"]]
    role=item["role"]
    detail={"runtime":"이 파일을 실행한 스크립트와 목적지는 별도 확인이 필요합니다.",
            "network":"상태 보고가 끊길 수 있습니다.", "storage":"동기화가 지연될 수 있습니다.",
            "backup":"백업이나 복원이 지연될 수 있습니다."}.get(role,"이 주소가 필요한지는 별도로 확인하세요.")
    return f"{ROLES[role]} · {BASIS[item['basis']]} · 점검한 파일과 일치합니다. {detail}"


def incident(row):
    import events,eligibility,review
    if not os.path.lexists(location()):
        return None
    try:
        age=time.time()-row["first"]
        if not 0<=age<120:
            return {"state":"unverified"}
        paths={r["path"] for r in eligibility.decode(review.ARCHIVE.read_bytes())
               if digest(r["path"])==row["app"]}
        if len(paths)==1:
            return inspect(paths.pop(),row["first"])
        raw=events.snapshot(min(120,max(5,int(age)+5)))
        keys={e.key for e in events.parse(raw,time.time()) if e.app==row["app"]
              and digest("incident:"+e.key)==row["id"] and e.at==row["first"]}
        for line in raw.splitlines():
            rec=json.loads(line)
            m=events.MESSAGE.fullmatch(rec.get("eventMessage",""))
            if m and digest(m[1])==row["app"] and digest(
                    f"{rec['bootUUID']}:{rec['machTimestamp']}:{row['app']}") in keys:
                return inspect(m[1],row["first"])
    except (OSError,Problem,KeyError,ValueError,TypeError,plistlib.InvalidFileException):
        pass
    return {"state":"unverified"}
