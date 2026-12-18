"""Decode selected data fields only. No object instantiation or subprocess."""
import plistlib
from pathlib import Path
from common import Problem, digest, label, wrapper_ref

ARCHIVE = Path("/Library/Objective-See/LuLu/rules.plist")


def load(path=ARCHIVE, *, wrappers=None):
    try:
        with path.open("rb") as stream:
            archive = plistlib.load(stream)
        return decode(archive, wrappers=wrappers)
    except OSError:
        raise Problem("rules_unreadable") from None
    except Exception:
        raise Problem("unsupported_rules") from None


def decode(archive, *, wrappers=None):
    objects = archive["$objects"]
    if archive["$archiver"] != "NSKeyedArchiver" or objects[0] != "$null":
        raise ValueError

    def value(ref):
        if isinstance(ref, plistlib.UID):
            return objects[int(ref)] if int(ref) else None
        return ref

    def mapping(ref):
        node = value(ref)
        keys, values = node["NS.keys"], node["NS.objects"]
        result = {value(k): value(v) for k, v in zip(keys, values, strict=True)}
        if len(result) != len(keys):
            raise ValueError
        return result

    groups = {}
    for key, entry in mapping(archive["$top"]["root"]).items():
        if not isinstance(key, str) or not key:
            raise ValueError
        rules = []
        for ref in mapping(entry)["rules"]["NS.objects"]:
            rule = value(ref)
            action = value(rule["action"])
            disabled = value(rule.get("isDisabled"))
            if type(action) is not int or action not in (0, 1) or disabled not in (0, 1, None):
                raise ValueError
            path = value(rule["path"])
            if not isinstance(path, str) or not path:
                raise ValueError
            if wrappers is not None and "/Wrapper/" in path and not action and not disabled:
                hint = wrapper_ref(path, value(rule.get("endpointAddr")), value(rule.get("endpointPort")),
                                   value(rule.get("type")))
                if hint and value(rule.get("key")) == key:
                    wrappers.add(hint, key, label(path), digest(path))
            rules.append(dict(action=("block", "allow")[action], disabled=bool(disabled),
                              app=digest(path), name=label(path)))
        groups[digest(key)] = rules
    return groups
