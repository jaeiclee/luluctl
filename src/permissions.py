"""Explicit administrator provisioning. Never grant a user-writable app sudo."""
import subprocess
import sys
import zipfile

from common import Problem, emit
from eligibility import require
import rule_writer as writer

PROGRAM = writer.BASE / "writer"
# The bootstrap runs only under the administrator's ordinary sudo authorization.
# The installed command has no install, remove, path selection or shell mode.
BOOTSTRAP = r'''
import base64, os, stat, subprocess, sys, tempfile
from pathlib import Path
base = Path("/private/var/db/luluctl")
entry = Path("/private/etc/sudoers.d/luluctl")
uid = int(os.environ["SUDO_UID"])
if uid <= 0 or os.geteuid() or not sys.flags.isolated or not sys.flags.no_site:
    sys.exit("administrator_required")
os.umask(0o077)
def secure(path, folder=True):
    st=path.lstat()
    if st.st_uid or st.st_mode & 0o022 or not (stat.S_ISDIR(st.st_mode) if folder else
                                              stat.S_ISREG(st.st_mode) and st.st_nlink==1):
        sys.exit("unsafe_location")
for path in (base.parent,entry.parent):
    secure(path)
if not os.path.lexists(base):
    base.mkdir(mode=0o700)
    base.chmod(0o755)
secure(base)
owner,exe=base/"owner",base/"writer"
line=("#%d ALL=(root) NOPASSWD: NOSETENV: %s \"\"\n" % (uid,exe)).encode()
for p,expected in ((owner,str(uid).encode()),(entry,line)):
    if os.path.lexists(p):
        secure(p,False)
        if p.read_bytes()!=expected:
            sys.exit("foreign_installation")
if os.path.lexists(exe):
    secure(exe,False)
    if not owner.exists():
        sys.exit("unknown_writer")
def put(path,data,mode):
    with tempfile.NamedTemporaryFile(dir=path.parent,prefix=".luluctl.",delete=False) as f:
        tmp=Path(f.name)
        try:
            f.write(data)
            f.flush()
            os.fchmod(f.fileno(),mode)
            os.fsync(f.fileno())
            if path==entry:
                subprocess.run(["/usr/sbin/visudo","-cqf",tmp],check=True)
            os.replace(tmp,path)
        finally:
            tmp.unlink(missing_ok=True)
if sys.argv[1] not in ("install","remove"):
    sys.exit("invalid_action")
if sys.argv[1]=="install":
    put(owner,str(uid).encode(),0o644)
    put(exe,base64.b64decode(PAYLOAD),0o755)
    put(entry,line,0o440)
    if subprocess.run(["/usr/sbin/visudo","-cq"]).returncode:
        entry.unlink()
        sys.exit("sudoers_check_failed")
else:
    entry.unlink(missing_ok=True)
    exe.unlink(missing_ok=True)
    owner.unlink(missing_ok=True)
'''


def source():
    with zipfile.ZipFile(sys.argv[0]) as z:
        return z.read("rule_writer.py")


def invoke(request, expected):
    import json
    try:
        writer.safe(writer.BASE,True)
        writer.safe(PROGRAM)
        require(PROGRAM.read_bytes()==source(),"writer_update_required")
        result = subprocess.run(["/usr/bin/sudo","-n",str(PROGRAM)],input=json.dumps(request).encode(),
                                capture_output=True,timeout=35,cwd="/",
                                env={"PATH":"/usr/bin:/bin:/usr/sbin:/sbin","LC_ALL":"C"})
    except FileNotFoundError:
        raise Problem("writer_not_installed") from None
    except (OSError,ValueError,subprocess.TimeoutExpired):
        raise Problem("writer_unavailable") from None
    require(result.returncode==0 and result.stdout.strip()==expected,
            "writer_permission_denied" if expected==b"ready" else "write_unconfirmed")


def command(action):
    import base64
    import recovery
    recovery.installed()
    if action!="status":
        require(sys.stdin.isatty() and sys.stderr.isatty(),"interactive_terminal_required")
        if action=="install":
            print("Grant this account unattended access to the bundled LuLu writer. "
                  "Any process under this account can invoke it. It can change eligible rules "
                  "and restart filtering. Type INSTALL to proceed.",file=sys.stderr)
            require(input()=="INSTALL","cancelled")
        script="PAYLOAD="+repr(base64.b64encode(source()))+"\n"+BOOTSTRAP
        result=subprocess.run(["/usr/bin/sudo","-k","/usr/bin/python3","-IS","-",action],
                              input=script.encode(),cwd="/",env={"PATH":"/usr/bin:/bin:/usr/sbin:/sbin"})
        require(result.returncode==0,"permission_setup_failed")
    if action!="remove":
        invoke({"check":1},b"ready")
    emit(kind="permissions",installed=action!="remove")
