"""Build and install the user-local CLI bundle. No privileged operations."""
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tempfile

HOME = Path.home()
BUNDLE = "io.github.jaeiclee.luluctl"
LABEL = BUNDLE + ".monitor"
DOMAIN = f"gui/{os.getuid()}"
APP = HOME / "Applications/luluctl.app"
CLI = APP / "Contents/MacOS/luluctl"
LINK = HOME / ".local/bin/luluctl"
STATE = HOME / "Library/Application Support/luluctl"
JOB = HOME / "Library/LaunchAgents" / (LABEL + ".plist")
PRODUCT = Path("build/luluctl.app")
LEGACY = dict(Label=LABEL, ProgramArguments=[str(CLI), "monitor"], RunAtLoad=True, KeepAlive=False,
              LimitLoadToSessionType="Aqua", ProcessType="Background")
PRIOR = dict(LEGACY, ProgramArguments=[str(CLI), "monitor", "--managed"],
              KeepAlive={"SuccessfulExit": False}, ThrottleInterval=10)
BACKGROUND = dict(PRIOR,AssociatedBundleIdentifiers=[BUNDLE])
CONFIG = dict(BACKGROUND,ProcessType="Standard")


def build():
    if sys.version_info < (3, 11):
        sys.exit("Use Python 3.11 or newer")
    root = PRODUCT / "Contents"
    resources = root / "Resources"
    resources.mkdir(parents=True, exist_ok=True)
    (root / "MacOS").mkdir(exist_ok=True)
    shutil.copyfile("luluctl", resources / "cli.pyz")
    for name in ("plugin.yaml","__init__.py"):
        (resources/"luluctl-actions").mkdir(exist_ok=True)
        shutil.copyfile(Path("macos/luluctl-actions")/name,resources/"luluctl-actions"/name)
    shutil.copyfile("macos/luluctl/SKILL.md", resources / "SKILL.md")
    shutil.copyfile("LICENSE", resources / "LICENSE")
    shutil.copyfile("build/AppIcon.icns", resources / "AppIcon.icns")
    shutil.copy("build/launcher", root / "MacOS/luluctl")
    info = dict(CFBundleName="luluctl", CFBundleDisplayName="luluctl",
                CFBundleIdentifier=BUNDLE, CFBundleExecutable="luluctl",
                CFBundlePackageType="APPL", CFBundleIconFile="AppIcon.icns",
                CFBundleShortVersionString="0.15.0", CFBundleVersion="35",
                NSLocalNetworkUsageDescription="설정한 로컬 판단 모델에 연결해 차단된 서비스의 용도를 검토합니다.",
                LSUIElement=True, CLIInterpreter=sys.executable)
    (root / "Info.plist").write_bytes(plistlib.dumps(info))
    subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", PRODUCT], check=True)
    subprocess.run(["/usr/bin/codesign", "--verify", "--strict", PRODUCT], check=True)


def link_command():
    # A symlink can lose the macOS bundle identity when invoked from PATH.
    with LINK.open("x") as stream:
        stream.write('#!/bin/sh\nexec "$HOME/Applications/luluctl.app/Contents/MacOS/luluctl" "$@"\n')
    LINK.chmod(0o700)
    subprocess.run([LINK, "--version"], check=True)


def install():
    if any(os.path.lexists(p) for p in (LINK, APP)):
        sys.exit("Installation target occupied. See README for upgrades.")
    APP.parent.mkdir(exist_ok=True)
    LINK.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=APP.parent) as folder:
        staged = Path(folder) / APP.name
        shutil.copytree(PRODUCT, staged)
        subprocess.run(["/usr/bin/codesign", "--verify", "--strict", staged], check=True)
        staged.rename(APP)
    link_command()


def loaded():
    return subprocess.run(["/bin/launchctl", "print", DOMAIN + "/" + LABEL],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0


def agent(start):
    if JOB.is_symlink() or (JOB.exists() and plistlib.loads(JOB.read_bytes()) not in (LEGACY, PRIOR, BACKGROUND, CONFIG)):
        sys.exit("Refusing to change a different LaunchAgent")
    if start:
        if loaded():
            sys.exit("Already loaded. Check luluctl events status.")
        subprocess.run([CLI, "doctor"], check=True)
        STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
        if STATE.is_symlink() or STATE.stat().st_uid != os.getuid() or STATE.stat().st_mode & 0o077:
            sys.exit("Unsafe monitor directory")
        if JOB.exists() and plistlib.loads(JOB.read_bytes()) != CONFIG:
            sys.exit("Stop the previous job before starting this version")
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
        from monitor import reset_guard
        reset_guard(STATE)
        JOB.parent.mkdir(exist_ok=True)
        if not JOB.exists():
            with JOB.open("xb") as stream:
                plistlib.dump(CONFIG, stream)
        subprocess.run(["/bin/launchctl", "bootstrap", DOMAIN, JOB], check=True)
    elif JOB.exists():
        if loaded():
            subprocess.run(["/bin/launchctl", "bootout", DOMAIN, JOB], check=True)
        JOB.unlink()


if __name__ == "__main__":
    os.umask(0o077)
    {"build": build, "install": install, "start": lambda: agent(True),
     "stop": lambda: agent(False)}[sys.argv[1]]()
