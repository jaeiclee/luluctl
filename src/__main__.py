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
    cli = Parser(prog="luluctl", description="Identify blocked apps, explain likely impact and review exact connections on macOS")
    cli.add_argument("--version", action="version", version="luluctl 0.16.1")
    cli.epilog = "Installed bundle also supports notifications enable, notifications status and credentials --help."
    commands = cli.add_subparsers(required=True, dest="command")
    commands.add_parser("doctor", aliases=["status"], help="check app, default archive and log access")
    commands.add_parser("setup",help="check installation and optional routes offline")
    mcp=commands.add_parser("mcp",help="serve local review tools over stdio")
    mcp.add_argument("--details",action="store_true",help="expose filtered names and destinations to this MCP host")
    auth=commands.add_parser("permissions",help="provision or revoke the bundled rule writer")
    auth.add_argument("action",choices=["install","status","remove"])
    services=commands.add_parser("services",help="manage verified first-contact service grants on macOS")
    import homelab,preferences
    homelab.register(services)
    preferences.register(commands)
    import tasks
    tasks.register(commands)
    packages=commands.add_parser("brew",help="verify and follow approved Homebrew/core path upgrades")
    packages.add_argument("action",choices=["status","check","enable","off","enroll"])
    packages.add_argument("formula",nargs="?")
    monitor = commands.add_parser("monitor", help="installed desktop supervisor")
    mode = monitor.add_mutually_exclusive_group()
    mode.add_argument("--history", action="store_true", help="show local monitor transitions without starting it")
    mode.add_argument("--reset-guard", action="store_true", help="reset a stopped monitor after fixing the failure")
    mode.add_argument("--managed", action="store_true", help=argparse.SUPPRESS)
    check = commands.add_parser("check",help="look up recent LuLu blocks and current rules by app name")
    check.add_argument("app")
    check.add_argument("--hours",type=int,default=24)
    check.add_argument("--json",action="store_true")
    import decision
    model = commands.add_parser("model",help="choose the app's notification decision model")
    model_cmd = model.add_subparsers(required=True,dest="action")
    for action in ("status","off","test","monitor-test","request-access","disable-byok"):
        model_cmd.add_parser(action)
    setup = model_cmd.add_parser("configure")
    import byok
    model_cmd.add_parser("confirm-openai-byok").add_argument("--model",default=byok.MODEL)
    target=setup.add_mutually_exclusive_group(required=True)
    target.add_argument("--host",help="loopback or private IPv4 address")
    target.add_argument("--endpoint",help="private model base URL including /v1")
    setup.add_argument("--port",type=int)
    setup.add_argument("--model",default="auto",help="exact model ID from the server inventory, or auto")
    repair = commands.add_parser("repair", help="manage existing-allow recovery on macOS")
    repair.add_argument("action", choices=("check", "status", "arm", "off"))
    review_cmd = commands.add_parser("review", help="optional AI review of new desktop incidents")
    review_sub = review_cmd.add_subparsers(required=True, dest="action")
    config = review_sub.add_parser("configure", help="replace enabled routes, omit all flags to disable")
    config.add_argument("--apple", action="store_true")
    config.add_argument("--slack-dm", metavar="D…", help="opt in to sending assessments to a verified Slack DM")
    config.add_argument("--slack-mode",choices=("socket","relay"),default="socket")
    review_sub.add_parser("slack-action",help="accept one verified Slack action via stdin in relay mode")
    config.add_argument("--owner-details", action="store_true", help="include app and public service details in owner DM")
    review_sub.add_parser("button-test",help="send one synthetic button card to the configured owner DM")
    review_sub.add_parser("list")
    review_sub.add_parser("remembered", help="list saved notification decisions")
    review_sub.add_parser("forget", help="ask again on a new block").add_argument("id")
    show = review_sub.add_parser("show", help="check one incident locally")
    show.add_argument("id")
    show.add_argument("--names", action="store_true")
    decide = review_sub.add_parser("decide", help="answer a question or preview an exact change")
    decide.add_argument("id")
    decide.add_argument("answer", choices=("keep", "investigate", "dismiss", "allow", "restore"))
    decide.add_argument("--confirm",help="apply the preview bound to this decision token")
    check = review_sub.add_parser("test")
    check.add_argument("--send-test", action="store_true", help="send one synthetic review to configured DM")
    rules = commands.add_parser("rules", help="read default archive only")
    children = rules.add_subparsers(required=True, dest="action")
    audit = children.add_parser("audit",help="review active permit scope and overlaps without changing rules")
    audit.add_argument("--app",help="filter by exact app or executable name")
    audit.add_argument("--json",action="store_true")
    for name in ("list", "inspect"):
        cmd = children.add_parser(name)
        if name == "inspect":
            cmd.add_argument("id", help="exact group or app hash")
        cmd.add_argument("--names", action="store_true", help="show local executable names")
    events = commands.add_parser("events", help="read blocks and manage local delivery receipts")
    children = events.add_subparsers(required=True, dest="action")
    for name in ("recent", "tail", "status", "next", "ack", "fail"):
        cmd = children.add_parser(name)
        if name != "recent":
            cmd.add_argument("--state", required=name != "status", help="private directory (0700)")
            cmd.add_argument("--consumer", default="local")
        if name in ("tail", "recent"):
            cmd.add_argument("--fixture-stdin", action="store_true", help="synthetic ndjson only")
            cmd.add_argument("--names", action="store_true", help="show executable basenames")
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
    if args.command == "events" and args.action == "status" and not args.state:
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
    if args.action=="audit":
        import permits
        return permits.audit(args)
    import review
    groups = review.load()
    matched = 0
    for group, items in groups.items():
        if args.action == "inspect" and args.id != group and not any(
                item["app"] == args.id for item in items):
            continue
        matched += 1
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
    wake = getattr(args, "wake", None)
    health = getattr(args, "health", None)
    while True:
        if health:
            health.phase = "workers"
        if enqueue and not all(worker.is_alive() for worker in args.worker):
            raise Problem("review_worker_stopped")
        start = time.time()
        if health:
            health.phase = "cursor"
        floor, _ = spool.window(db, start)
        if health:
            health.phase = "read"
        records = events.read(min(125, math.ceil(start - floor) + 5), fixture)
        if health:
            health.phase = "review"
        group = None
        if enqueue:
            import routing
            routing.expire(db)
            records = [r for r in records if not db.execute(
                "SELECT 1 FROM seen WHERE key=?", (r.key,)).fetchone()]
            records = routing.prepare(records,triage.settings())
            group = routing.group
        if health:
            health.phase = "commit"
        alerts, gap = spool.ingest(db, records, start, time.time(), enqueue, group)
        if health:
            if gap:
                health.record("backfill_truncated")
            health.success()
            health.phase = "delivery"
        if enqueue and alerts:
            triage.review_ready.set()
            triage.delivery_ready.set()
        if gap:
            emit(error=True, issue="backfill_truncated")
            gaps = True
        for ident, event in alerts.items():
            if args.bell and sys.stderr.isatty():
                print("\a", end="", file=sys.stderr, flush=True)
            if sys.stdout.isatty():
                print(f"LuLu 연결 차단  {event.name}  {time.strftime('%H:%M:%S', time.localtime(event.at))}"
                      f"  app={event.app}", flush=True)
            else:
                fields = {"name": event.name} if args.names else {}
                emit(kind="preview", id=ident, app=event.app, at=event.at, **fields)
        if args.notify:
            import desktop
            desktop.drain(db, records, args.names)
        if cycles is not None:
            cycles -= 1
            if not cycles:
                return int(gaps)
        if wake is None:
            time.sleep(2)
        else:
            wake.wait(2)
            wake.clear()


def event_command(args):
    import events
    import spool
    fixture = sys.stdin.buffer if getattr(args, "fixture_stdin", False) else None
    if args.action == "recent":
        if not 1 <= args.seconds <= 900:
            raise Problem("invalid_window")
        start = time.time() - args.seconds
        summary = {}
        for event in events.read(args.seconds, fixture):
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
                if getattr(args, "supervisor", False):
                    import recovery
                    import tasks
                    args.worker.append(tasks.start(db))
                    args.worker.append(recovery.start(db))
                    import brew_apply
                    args.worker.append(brew_apply.start(db))
                    import buttons
                    import threading
                    retries=threading.Thread(target=buttons.retry_worker,daemon=True)
                    retries.start()
                    args.worker.append(retries)
                    import agent_work
                    args.wake = events.wakeup(agent_work.Stream() if agent_work.enabled() else None)
            import monitor
            def fallback():
                # A failed log read must not strand an already committed DM fallback.
                if enqueue_enabled:
                    import routing
                    routing.expire(db)
                desktop.drain(db, [], False)
            enqueue_enabled = bool(getattr(args, "worker", None))
            if not hasattr(args, "health"):
                args.health = monitor.Health(None)
            return args.health.run(lambda: tail(args, db, fixture), fallback)
        now = time.time()
        if args.action == "status":
            report = spool.status(db, now)
            if args.consumer == "desktop" and Path(args.state) == Path.home()/"Library/Application Support/luluctl":
                import monitor
                report["monitor"] = monitor.status(Path(args.state))
                if report["monitor"]["history_issue"]:
                    report["issues"].append(report["monitor"]["history_issue"])
                if report["monitor"]["stopped"]:
                    report["issues"].append("restart_limit")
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
        if len(sys.argv)==2 and sys.argv[1] in ("_blocks","_button","_refresh","_recheck"):
            import buttons
            return buttons.handle(sys.argv[1])
        if sys.argv[1:]==["_model"]:
            import decision
            return decision.helper()
        args = options()
        if args.command=="setup":
            import setup_status
            return setup_status.show()
        if args.command=="mcp":
            import mcp_stdio
            return mcp_stdio.serve(args.details)
        if args.command=="permissions":
            import permissions
            return permissions.command(args.action)
        if args.command=="check":
            import check
            return check.command(args)
        if args.command=="model":
            import decision
            return decision.command(args)
        if args.command=="tasks":
            import tasks
            return tasks.command(args)
        if args.command=="config":
            import preferences
            return preferences.command(args)
        if args.command=="services":
            if args.action in ("discover","add","remove","list"):
                import homelab
                return homelab.manage(args)
            import services
            return services.command(args.action)
        if args.command=="brew":
            import brew
            return brew.command(args.action,args.formula)
        if args.command == "repair":
            import recovery
            return recovery.command(args.action)
        if args.command == "monitor":
            import monitor
            state = Path.home() / "Library/Application Support/luluctl"
            if args.history:
                return monitor.show_history(state)
            import recovery
            recovery.installed()
            if args.reset_guard:
                info = state.lstat()
                if state.is_symlink() or not state.is_dir() or info.st_uid != os.getuid() or info.st_mode & 0o077:
                    raise Problem("need_private_directory")
                if monitor.starts(state) != 5:
                    raise Problem("monitor_not_stopped")
                monitor.reset_guard(state)
                emit(kind="monitor_reset", started=False)
                return 0
            health = monitor.Health(state if args.managed else None)
            try:
                return event_command(argparse.Namespace(command="events", action="tail", state=state, cycles=None,
                                    notify=True, health=health, names=True, consumer="desktop", bell=False, supervisor=True))
            except Exception as exc:
                health.failed(exc)
                raise
        if getattr(args, "command", None) == "review":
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
