"""Display-only context. Never used to select, authorize or change a rule."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from common import digest, label

CATALOG = Path.home() / "Library/Application Support/luluctl/origins.json"
ROLES = {
    "mcp_tunnel": ("이 Mac의 도구를 원격에서 쓸 수 있게 연결합니다.",
                   "차단하면 도구 목록을 불러오거나 실행하지 못할 수 있습니다."),
}
IMPACTS = {
    "api.openai.com": ("OpenAI API 연결", "이 앱에서 OpenAI를 이용하는 기능이 응답하지 않을 수 있습니다."),
    "chatgpt.com": ("ChatGPT 웹 서비스 연결", "로그인이나 대화 불러오기가 실패할 수 있습니다."),
    "api.github.com": ("GitHub API 연결", "저장소나 이슈 목록을 갱신하지 못할 수 있습니다."),
    "github.com": ("GitHub 연결", "저장소 접근이나 파일 다운로드가 실패할 수 있습니다."),
    "registry.npmjs.org": ("npm 패키지 조회 또는 다운로드", "패키지 설치나 업데이트가 실패할 수 있습니다."),
    "pypi.org": ("Python 패키지 조회 또는 다운로드", "패키지 설치나 업데이트가 실패할 수 있습니다."),
    "firebaseremoteconfig.googleapis.com": ("Firebase 원격 설정 조회", "앱이 새 설정을 불러오지 못할 수 있습니다."),
    "firebase-settings.crashlytics.com": ("Crashlytics 설정 조회", "오류 보고 설정을 불러오지 못할 수 있습니다."),
    "firebaselogging-pa.googleapis.com": ("Firebase 로그 서비스 연결", "로그 전송에 영향을 줄 수 있습니다. 앱의 주 기능에 필요한지는 알 수 없습니다."),
    "app-measurement.com": ("앱 사용 통계 서비스 연결", "통계 집계에 영향을 줄 수 있습니다. 실제 전송 내용은 확인할 수 없습니다."),
}


def safe_name(value):
    return (isinstance(value,str) and value==value.strip() and label(value)==value
            and re.fullmatch(r"[A-Za-z0-9가-힣][A-Za-z0-9가-힣 .()+_：:-]{0,47}",value)
            and not re.search(r"(?i)password|passwd|api[_-]?key|bearer|[a-f0-9]{16}",value))


def profile(path):
    # Private annotations only apply to the recorded executable bytes and path.
    try:
        info=CATALOG.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid()
                or info.st_mode & 0o077 or info.st_size>65536):
            return None
        item=json.loads(CATALOG.read_text()).get(digest(path))
        if (not item or not safe_name(item["app"]) or item["role"] not in ROLES
                or not re.fullmatch("[0-9a-f]{64}",item["sha256"])):
            return None
        if os.path.realpath(path)!=path or not os.path.isfile(path):
            return None
        with open(path,"rb") as stream:
            st=os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size>128*1024*1024:
                return None
            if hashlib.file_digest(stream,"sha256").hexdigest()!=item["sha256"]:
                return None
        return item
    except (OSError, KeyError, AttributeError, ValueError, TypeError, RecursionError):
        return None


def identify(path,title):
    executable=label(path)
    if not safe_name(executable):
        executable=None
    item=profile(path)
    if item:
        title=item["app"]
    elif not title and ".app/Contents/" in path:
        bundle=path.split(".app/Contents/",1)[0].rsplit("/",1)[-1]
        bundle=label(bundle)
        if safe_name(bundle):
            title=bundle
    if not safe_name(title):
        title=executable.removesuffix(".app") if executable else None
    return dict(app=title or "앱 이름 미확인", executable=executable,
                role=item["role"] if item else None,
                adhoc=bool(item and item.get("adhoc") is True))


def explanation(info, host=None):
    role=info.get("role")
    if role in ROLES and (host is None or host=="api.openai.com"):
        task,impact=ROLES[role]
        return [f"*등록된 용도* · {task}",impact]
    known=[host] if host else info.get("services",[])
    if len(known)==1 and known[0] in IMPACTS:
        task,impact=IMPACTS[known[0]]
        return [f"*예상 용도* · {task}",impact]
    if len(known)>1:
        return ["여러 서비스가 함께 차단됐습니다. 각 연결의 용도는 다를 수 있습니다."]
    if info.get("executable") in ("node","node_repl","python","python3","ruby","java"):
        return ["여러 앱이 공유하는 실행 도구입니다. 어떤 작업에서 연결했는지는 확인되지 않았습니다."]
    return ["이 기록만으로는 어떤 기능이 연결을 요청했는지 알 수 없습니다."]


def installed_name(identifier,executable):
    import subprocess
    import sys
    binary=Path(sys.argv[0]).absolute().parent.parent/"MacOS/luluctl"
    if not binary.is_file():
        return None
    try:
        result=subprocess.run([binary,"_app_name"],input=identifier+"\n"+executable+"\n",
                              text=True,capture_output=True,timeout=2,cwd="/")
        value=result.stdout.removesuffix("\n")
        if result.returncode==0 and safe_name(value):
            return value
    except (OSError,subprocess.TimeoutExpired,UnicodeError):
        pass
    return None


def wrapper_name(path,matches):
    """A transient iOS wrapper can vanish before the owner answers the DM."""
    import eligibility
    import review
    from common import Problem
    def canonical(value):
        return value[8:] if value.startswith("/private/var/") else value
    try:
        stem=Path(path).stem
        if not (path.endswith(".app") and "/Wrapper/" in path and safe_name(stem)):
            return None
        expected=canonical(path)+"/"+stem
        if any(canonical(p)!=expected for p,_,_,_ in matches):
            return None
        evidence={}
        for rule in eligibility.decode(review.ARCHIVE.read_bytes()):
            ref=(rule["path"],rule.get("endpointAddr"),rule.get("endpointPort"),rule["type"])
            if ref in matches and rule["action"]==0 and not rule.get("isDisabled"):
                if ref in evidence:
                    return None
                evidence[ref]=rule["key"]
        if evidence.keys()!=matches or len(set(evidence.values()))!=1:
            return None
        identifier=next(iter(evidence.values()))
        if not re.fullmatch(r"[a-zA-Z0-9_-]+(?:[.][a-zA-Z0-9_-]+)+",identifier):
            return None
        name=installed_name(identifier,stem)
        if name:
            return name,stem
    except (Problem,OSError,TypeError,ValueError,KeyError,IndexError,AttributeError,OverflowError):
        pass
    return None
