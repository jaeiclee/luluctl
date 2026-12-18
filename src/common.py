import hashlib
import json
import re
import sys
import unicodedata
from pathlib import PurePosixPath


class Problem(Exception):
    """Only fixed diagnostic codes may cross this boundary."""


def emit(error=False, **fields):
    print(json.dumps({"v": 1, **fields}, ensure_ascii=False, separators=(",", ":")),
          file=sys.stderr if error else sys.stdout, flush=True)


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()[:32]


def label(path):
    # Interactive convenience only. Never store this in the spool.
    name = unicodedata.normalize("NFC", PurePosixPath(path).name)
    if (re.fullmatch(r"[\w .+()：:-]{1,48}", name)
            and not re.search(r"[:：](?! )", name)
            and not re.search(r"(?i)token|secret|xox.|sk-|[a-z0-9_-]{24}", name)):
        return name
    return "[hidden]"


def wrapper_ref(path, host, port, kind):
    """Ephemeral join key for the rule printed in a wrapped app's event."""
    if not (isinstance(host, str) and isinstance(port, str) and type(kind) is int):
        return None
    parent, _, exe = path.rpartition("/")
    if ("/Wrapper/" not in parent or not parent.endswith(".app")
            or parent.rsplit("/", 1)[-1] != exe + ".app" or label(exe) != exe):
        return None
    return digest(json.dumps([path, host, port, kind]))
