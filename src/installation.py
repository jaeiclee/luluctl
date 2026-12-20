"""Recognize the user bundle or the currently linked Homebrew keg only."""
from pathlib import Path
import sys

PREFIXES = (Path("/opt/homebrew"), Path("/usr/local"))
CLI = Path("Contents/Resources/cli.pyz")


def brew_bundle():
    running = Path(sys.argv[0]).absolute()
    for prefix in PREFIXES:
        opt = prefix / "opt/luluctl"
        try:
            keg = opt.resolve(strict=True)
            if keg.parent != prefix / "Cellar/luluctl":
                continue
            app = Path("libexec/luluctl.app")
            if running not in (keg/app/CLI, opt/app/CLI):
                continue
            if running.resolve(strict=True) == keg/app/CLI:
                return opt/app
        except (OSError, RuntimeError):
            continue
    return None


def installed():
    return (Path(sys.argv[0]).absolute() == Path.home()/"Applications/luluctl.app"/CLI
            or brew_bundle() is not None)


def bundle():
    return brew_bundle() or Path.home()/"Applications/luluctl.app"
