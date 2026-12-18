import argparse
import math
import os
import plistlib
import re
import sqlite3
import sys
import time
from collections import Counter
from pathlib import Path

from common import Problem, emit

APP = Path("/Applications/LuLu.app/Contents/Info.plist")


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Problem("invalid_arguments_use_help")


def options():
    cli = Parser(prog="luluctl", description="Unofficial LuLu CLI • read-only review and local alerts")
    cli.add_argument("--version", action="version", version="luluctl 0.3.1")
    cli.epilog = "Installed bundle also supports notifications enable and notifications status."
    commands = cli.add_subparsers(required=True, dest="command")
    commands.add_parser("doctor", aliases=["status"], help="check app, default archive and log access")
    review_cmd = commands.add_parser("review", help="optional AI review of new desktop incidents")
    review_sub = review_cmd.add_subparsers(required=True, dest="action")
    config = review_sub.add_parser("configure", help="replace enabled routes, omit all flags to disable")
    config.add_argument("--apple", action="store_true")
    config.add_argument("--hermes", action="store_true")
    config.add_argument("--slack-dm", metavar="D…", help="opt in to sending assessments to one Hermes Slack DM")
    review_sub.add_parser("list")
    check = review_sub.add_parser("test")
    check.add_argument("--send-test", action="store_true", help="send one synthetic review to configured DM")
    rules = commands.add_parser("rules", help="read default archive only")
    children = rules.add_subparsers(required=True, dest="action")
    for name in ("list", "inspect"):
        cmd = children.add_parser(name)
        if name == "inspect":
            cmd.add_argument("id", help="exact group or app hash")
        cmd.add_argument("--names", action="store_true", help="show local app or executable names")
    events = commands.add_parser("events", help="read blocks and manage local delivery receipts")
    children = events.add_subparsers(required=True, dest="action")
    for name in ("recent", "tail", "status", "next", "ack", "fail"):
        cmd = children.add_parser(name)
        if name != "recent":
            cmd.add_argument("--state", required=name != "status", help="private directory (0700)")
            cmd.add_argument("--consumer", default="local")
        if name in ("tail", "recent"):
            cmd.add_argument("--fixture-stdin", action="store_true", help="synthetic ndjson only")
            cmd.add_argument("--names", action="store_true", help="show local app or executable names")
        if name == "recent":
            cmd.add_argument("--seconds", type=int, default=900)
        if name == "tail":
            cmd.add_argument("--cycles", type=int, help="stop after N snapshots")
            cmd.add_argument("--notify", action="store_true", help="consume new blocks via macOS alerts")
            cmd.add_argument("--bell", action="store_true", help="ring terminal on first block")
        if name in ("ack", "fail"):
            cmd.add_argument("id")
            cmd.add_argument("attempt", type=int)
    args = cli.parse_args()
    if getattr(args, "action", None) == "status" and not args.state:
        args.state = Path.home() / "Library/Application Support/luluctl"
        args.consumer = "desktop"
    if hasattr(args, "consumer") and not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", args.consumer):
        raise Problem("invalid_consumer")
    if getattr(args, "notify", False):
        if args.fixture_stdin or args.consumer != "local":
            raise Problem("desktop_requires_local_live_source")
        args.consumer = "desktop"
    elif getattr(args, "consumer", None) == "desktop" and args.action != "status":
        raise Problem("reserved_consumer")
    return args


def doctor():
    import review
    import events
    checks = {"enforcement": "unverified"}
    issues = []
    try:
        with APP.open("rb") as stream:
            version = plistlib.load(stream)["CFBundleShortVersionString"]
        if not re.fullmatch(r"\d+(\.\d+){1,3}", version):
            raise ValueError
        checks["app"] = version
        if version != "4.6.0":
            issues.append("untested_version")
    except Exception:
        issues.append("missing_or_invalid_app")
    try:
        groups = review.load()
        checks.update(default_groups=len(groups), default_rules=sum(map(len, groups.values())))
    except Problem as exc:
        issues.append(str(exc))
    try:
        checks["blocks_120s"] = len(events.read(120))
    except Problem as exc:
        issues.append(str(exc))
    emit(kind="doctor", issues=issues, **checks)
    return 1 if issues else 0


def rules(args):
    import review
    import display
    binary = display.bundled() if args.names else None
    index = display.Wrappers(binary) if binary else None
    groups = review.load(wrappers=index)
    matched = 0
    for group, items in groups.items():
        if args.action == "inspect" and args.id != group and not any(
                item["app"] == args.id for item in items):
            continue
        matched += 1
        if index:
            for item in items:
                if (name := index.rule_name(item["app"])):
                    item["name"] = name
        if args.action == "list":
            fields = dict(Counter("disabled" if r["disabled"] else r["action"] for r in items))
            if args.names:
                fields["names"] = sorted(set(r["name"] for r in items))
            emit(kind="rule_group", group=group, **fields)
        else:
            for item in items:
                if not args.names:
                    item.pop("name")
                emit(kind="rule", group=group, **item)
    if not matched and args.action == "inspect":
        raise Problem("no_exact_match")
    emit(kind="rule_summary", groups=matched)


def tail(args, db, fixture):
    import events
    import spool
    enqueue = None
    if getattr(args, "worker", None):
        import triage
        enqueue = triage.enqueue
    cycles = 1 if fixture is not None else args.cycles
    gaps = False
    while True:
        if enqueue and not args.worker.is_alive():
            raise Problem("review_worker_stopped")
        start = time.time()
        floor, _ = spool.window(db, start)
        records = events.read(min(125, math.ceil(start - floor) + 5), fixture)
        alerts, gap = spool.ingest(db, records, start, time.time(), enqueue)
        if gap:
            emit(error=True, issue="backfill_truncated")
            gaps = True
        # Resolve names only for presentation. Ignore overlap scans with nothing to deliver.
        if args.names and fixture is None and (alerts or (args.notify and db.execute(
                "SELECT 1 FROM incidents WHERE status='pending' AND due<=? LIMIT 1",
                (time.time(),)).fetchone())):
            from display import named_events
            records = named_events(records)
            names = {event.app: event.name for event in records}
        else:
            names = {}
        for ident, event in alerts.items():
            name = names.get(event.app, event.name)
            if args.bell and sys.stderr.isatty():
                print("\a", end="", file=sys.stderr, flush=True)
            if sys.stdout.isatty():
                print(f"LuLu 연결 차단  {name}  {time.strftime('%H:%M:%S', time.localtime(event.at))}"
                      f"  app={event.app}", flush=True)
            else:
                fields = {"name": name} if args.names else {}
                emit(kind="preview", id=ident, app=event.app, at=event.at, **fields)
        if args.notify:
            import desktop
            desktop.drain(db, records, args.names)
        if cycles is not None:
            cycles -= 1
            if not cycles:
                return int(gaps)
        time.sleep(2)


def event_command(args):
    import events
    import spool
    fixture = sys.stdin.buffer if getattr(args, "fixture_stdin", False) else None
    if args.action == "recent":
        if not 1 <= args.seconds <= 900:
            raise Problem("invalid_window")
        start = time.time() - args.seconds
        summary = {}
        records = events.read(args.seconds, fixture)
        if args.names and fixture is None:
            from display import named_events
            records = named_events(records)
        for event in records:
            if event.at < start:
                continue
            item = summary.setdefault(event.app, dict(first=event.at, total=0))
            item.update(last=event.at, total=item["total"] + 1)
            if args.names:
                item["name"] = event.name
        for key, item in summary.items():
            emit(kind="history", app=key, **item)
        emit(kind="history_summary", apps=len(summary))
        return
    source = None
    if args.action == "tail":
        if args.cycles is not None and args.cycles < 1:
            raise Problem("invalid_cycles")
        source = "fixture" if fixture is not None else "unified-log"
    with spool.connect(args.state, args.consumer, source) as db:
        if args.action == "tail":
            if not args.notify:
                return tail(args, db, fixture)
            import desktop
            import triage
            if Path(args.state) == triage.STATE:
                args.worker = triage.start(db)
            for delay in (2, 5, None):
                try:
                    return tail(args, db, fixture)
                except Problem as exc:
                    if delay is None or str(exc) not in {"log_timeout", "log_denied_or_failed",
                                                        "missing_snapshot", "missing_footer"}:
                        desktop.submit(desktop.STOPPED, "Run luluctl doctor to check log access.")
                        raise
                    emit(error=True, issue=str(exc), retry_after=delay)
                    time.sleep(delay)
        now = time.time()
        if args.action == "status":
            report = spool.status(db, now)
            emit(kind="delivery_status", **report)
            return int(bool(report["issues"]))
        if args.action == "next":
            item = spool.claim(db)
            if item:
                item["source"] = db.execute("SELECT source FROM config").fetchone()[0]
                emit(**item)
            return
        status = spool.settle(db, args.id, args.attempt, args.action == "ack")
        emit(kind="receipt", status=status)
        return int(status == "failed")


def main():
    os.umask(0o077)
    try:
        if len(sys.argv) == 3 and sys.argv[1] == "_hermes":
            import hermes_review
            return hermes_review.main()
        args = options()
        if args.command == "review":
            import triage
            return triage.command(args)
        if args.command in ("doctor", "status"):
            return doctor()
        if args.command == "rules":
            return rules(args)
        return event_command(args)
    except Problem as exc:
        emit(error=True, issue=str(exc))
    except (OSError, sqlite3.Error):
        emit(error=True, issue="io_or_state_failure")
    except KeyboardInterrupt:
        return 130
    except Exception:
        emit(error=True, issue="unexpected_failure")
    return 2


if __name__ == "__main__":
    sys.exit(main())
