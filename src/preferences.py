"""Owner settings. Nothing here can arm rule writes or enroll a provider."""
from contextlib import contextmanager
import fcntl
import json
import os
import stat

from common import Problem,emit
from eligibility import require

DEFAULTS=dict(home="verified",internet="verified",unknown="observe",diagnostics="record",
              fallback="enrolled",timeout_ms=1000,notice_seconds=6)
OPTIONS=dict(home=("verified","review"),internet=("verified","review"),
             unknown=("observe","ask"),diagnostics=("record","ask"),
             fallback=("off","apple","enrolled"))
BOUNDS=dict(timeout_ms=(250,5000),notice_seconds=(6,45))


def register(commands):
    p=commands.add_parser("config",help="inspect or change local decision policy")
    actions=p.add_subparsers(dest="action",required=True)
    actions.add_parser("show")
    actions.add_parser("reset",help="restore decision defaults without changing provider or rule settings")
    edit=actions.add_parser("set",help="change only the supplied fields")
    for name,values in OPTIONS.items():
        edit.add_argument("--"+name,choices=values)
    for name,(low,high) in BOUNDS.items():
        edit.add_argument("--"+name.replace("_","-"),type=int,metavar=f"{low}..{high}")


def validate(data):
    require(isinstance(data,dict) and set(data)==set(DEFAULTS)
            and all(data[k] in values for k,values in OPTIONS.items())
            and all(type(data[k]) is int and lo<=data[k]<=hi for k,(lo,hi) in BOUNDS.items()),
            "invalid_policy")
    return data


def read():
    import triage
    path=triage.STATE/"policy.json"
    try:
        info=path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid==os.getuid() and info.st_nlink==1
                and info.st_size<4096 and not info.st_mode & 0o077,"unsafe_policy")
        return validate(json.loads(path.read_text()))
    except FileNotFoundError:
        return DEFAULTS.copy()
    except (ValueError,OSError,RecursionError):
        raise Problem("invalid_policy") from None


@contextmanager
def edit():
    import triage
    folder=triage.STATE
    folder.mkdir(mode=0o700,parents=True,exist_ok=True)
    info=folder.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid==os.getuid()
            and not info.st_mode & 0o077,"unsafe_settings_directory")
    with os.fdopen(os.open(folder/"config.lock",os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW,0o600),"w") as f:
        fcntl.flock(f,fcntl.LOCK_EX)
        yield


def permits(cfg,role):
    key="home" if role.startswith("home_") else "internet"
    return cfg.get("policy",DEFAULTS)[key]=="verified"


def command(args):
    import decision,triage,byok,monitor
    if args.action!="show":
        with edit():
            data=DEFAULTS.copy()
            if args.action=="set":
                changes={k:v for k,v in vars(args).items() if k in DEFAULTS and v is not None}
                require(changes,"missing_policy_option")
                data=validate(dict(read(),**changes))
            monitor.atomic(triage.STATE/"policy.json",json.dumps(data))
    cfg=decision.settings()
    emit(kind="config",policy=read(),model=cfg,apple=triage.routes()["apple"],
         byok=byok.selected() if byok.pin() else None)
