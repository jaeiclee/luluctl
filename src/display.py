"""Optional, local presentation of wrapped apps. Never changes event identities."""
from collections import defaultdict
from dataclasses import replace
from pathlib import Path
import re
import subprocess
import sys

from common import Problem, label


def bundled():
    archive = Path(sys.argv[0]).absolute()
    binary = archive.parent.parent / "MacOS/luluctl"
    if archive.name == "cli.pyz" and archive.parent.name == "Resources" and binary.is_file():
        return binary


def installed_name(binary, identifier, executable):
    if not re.fullmatch(r"[A-Za-z0-9_-]+(?:[.][A-Za-z0-9_-]+)+", identifier):
        return None
    try:
        response = subprocess.run([str(binary), "_app_name"], input=identifier+"\n"+executable+"\n",
                                  cwd="/", text=True, capture_output=True, timeout=2)
        name = response.stdout.removesuffix("\n")
        if (response.returncode == 0 and name == name.strip() and label(name) == name
                and not re.search(r"(?i)password|passwd|api[_-]?key|bearer|[a-f0-9]{16}", name)):
            return name
    except (OSError, subprocess.TimeoutExpired, UnicodeError):
        pass
    return None


class Wrappers:
    def __init__(self, binary):
        self.binary = binary
        self.rules = {}
        self.paths = defaultdict(set)
        self.cache = {}

    def rule_name(self, app):
        return self.resolve(self.paths[app]) if app in self.paths else None

    def add(self, ref, identifier, executable, app):
        self.paths[app].add(ref)
        # Duplicate rules are ambiguous even when identifiers agree.
        self.rules[ref] = None if ref in self.rules else (identifier, executable)

    def resolve(self, refs):
        candidates = {self.rules.get(ref) for ref in refs}
        if len(candidates) != 1 or None in candidates:
            return None
        candidate = candidates.pop()
        if candidate not in self.cache:
            self.cache[candidate] = installed_name(self.binary, *candidate)
        return self.cache[candidate]


def named_events(records):
    refs = defaultdict(set)
    for event in records:
        if event.wrapper:
            refs[event.app].add(event.wrapper)
    if not refs or not (binary := bundled()):
        return records
    import review
    index = Wrappers(binary)
    try:
        review.load(wrappers=index)
    except Problem:
        return records
    names = {app: index.resolve(matches) for app, matches in refs.items()}
    return [replace(event, name=names.get(event.app) or event.name) for event in records]
