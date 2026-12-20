"""Manage only our delimited signed-parent guard in the owner's zsh startup."""
import os
from pathlib import Path
import installation
import stat
import tempfile

from common import emit
from eligibility import require

START="# >>> luluctl signed agent shells >>>"
END="# <<< luluctl signed agent shells <<<"


def snippet():
    import agent_work
    app=installation.brew_bundle() or "$HOME/Applications/luluctl.app"
    cert="certificate leaf[subject.OU]"
    matches=" or ".join(f'(identifier "{ident}" and {cert} = "{team}")' for ident,team in agent_work.AGENTS.items())
    rule=f"anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and ({matches})"
    return f'''{START}
() {{
  emulate -L zsh
  local adapter="{app}/Contents/Resources/agent-python.zip"
  [[ $EUID != 0 && -f "$adapter" && -S "$HOME/Library/Application Support/luluctl/tasks.sock" ]] || return 0
  [[ ":$PYTHONPATH:" != *":$adapter:"* ]] || return 0
  local owner="$(/bin/ps -ww -p "$PPID" -o comm= 2>/dev/null)"
  [[ "$owner" == /* && -f "$owner" ]] || return 0
  /usr/bin/codesign --verify --strict -R='{rule}' "$owner" >/dev/null 2>&1 || return 0
  export LULUCTL_AGENT_SHELL="$PPID"
  export PYTHONPATH="$adapter${{PYTHONPATH:+:$PYTHONPATH}}"
}}
{END}
'''


def path():
    return Path.home()/".zshenv"


def content():
    p=path()
    try:
        info=p.lstat()
    except FileNotFoundError:
        return ""
    require(stat.S_ISREG(info.st_mode) and info.st_uid==os.getuid() and info.st_nlink==1
            and not info.st_mode&0o022 and info.st_size<512*1024,"unsafe_zshenv")
    return p.read_bytes().decode()


def installed():
    return snippet() in content()


def configure(setting):
    import preferences,monitor,tasks
    require(not os.environ.get("ZDOTDIR") or Path(os.environ["ZDOTDIR"])==Path.home(),"custom_zdotdir")
    with preferences.edit():
        old=content()
        block=snippet()
        if START in old or END in old:
            require(old.count(START)==old.count(END)==1 and block in old,"changed_shell_block")
        if setting=="on":
            require((installation.bundle()/"Contents/Resources/agent-python.zip").is_file(),
                    "missing_agent_adapter")
            new=old if block in old else old+("" if not old or old.endswith("\n") else "\n")+block
        else:
            new=old.replace(block,"")
        if new!=old:
            with tempfile.NamedTemporaryFile(dir=path().parent,delete=False) as f:
                f.write(new.encode())
                f.flush()
                os.fsync(f.fileno())
            try:
                require(content()==old,"zshenv_changed")
                os.replace(f.name,path())
            finally:
                Path(f.name).unlink(missing_ok=True)
        monitor.atomic(tasks.location("task-shell"),"1\n" if setting=="on" else "0\n")
    emit(kind="agent_shell",installed=installed(),next_shell=True)
