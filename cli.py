"""``hermes openshell ...``: inspect, reap and copy files in and out of this profile's sandboxes."""
from __future__ import annotations

import time


def _setup(parser) -> None:
    sub = parser.add_subparsers(dest="openshell_cmd")
    sub.add_parser("list", help="List this profile's per-session sandboxes")
    prune = sub.add_parser("prune", help="Delete sandboxes unused for longer than the TTL")
    prune.add_argument("--ttl-hours", type=float, default=None,
                       help="Override terminal.openshell_ttl_hours for this run")
    prune.add_argument("--dry-run", action="store_true", help="Only print what would go")
    rm = sub.add_parser("rm", help="Delete per-session sandboxes by name")
    rm.add_argument("names", nargs="*")
    rm.add_argument("--all", action="store_true", help="Delete every sandbox this profile manages")
    target_help = ("sandbox name, a unique part of its session key (e.g. the session id), or "
                   "'latest' for the most recently used")
    dl = sub.add_parser("download", help="Copy a file or directory out of a sandbox")
    dl.add_argument("target", help=target_help)
    dl.add_argument("sandbox_path", help="Path inside the sandbox")
    dl.add_argument("dest", nargs="?", default=".", help="Local destination (default: .)")
    up = sub.add_parser("upload", help="Copy a local file or directory into a sandbox")
    up.add_argument("target", help=target_help)
    up.add_argument("local_path", help="Local file or directory")
    up.add_argument("dest", nargs="?", default="",
                    help="Destination in the sandbox (default: its working directory)")
    up.add_argument("--git-ignore", action="store_true",
                    help="Apply .gitignore rules when uploading from a git work tree")
    rq = sub.add_parser("requests", help="Pending network and tool requests, with verdicts")
    rq.add_argument("target", nargs="?", default="", help=target_help + " (default: all)")
    ap = sub.add_parser("autopilot", help="Show or set a sandbox's decision-model mode")
    ap.add_argument("target", nargs="?", default="", help=target_help)
    ap.add_argument("mode", nargs="?", choices=["off", "advise", "auto"])
    jd = sub.add_parser("judge", help="Run the decision model over pending requests")
    jd.add_argument("target", nargs="?", default="", help=target_help + " (default: all)")
    jd.add_argument("--watch", action="store_true",
                    help="Keep sweeping every --interval seconds (headless autopilot)")
    jd.add_argument("--interval", type=float, default=15.0)


def resolve_target(target: str, rows: list[dict], fixed: str = "") -> str:
    """Sandbox name for *target*: an exact managed name, the fixed sandbox, ``latest``, or a
    substring that matches exactly one managed sandbox's session key. Raises ValueError."""
    names = {row["name"] for row in rows}
    if target in names or (fixed and target == fixed):
        return target
    if target == "latest":
        if not rows:
            raise ValueError("this profile has no per-session sandboxes")
        return max(rows, key=lambda r: float(r.get("last_used") or 0))["name"]
    hits = [row["name"] for row in rows if target and target in str(row.get("key") or "")]
    if len(hits) == 1:
        return hits[0]
    if hits:
        raise ValueError(f"{target!r} matches {len(hits)} sandboxes ({', '.join(sorted(hits))}); "
                         "use a longer part of the key or the name")
    raise ValueError(f"no sandbox of this profile matches {target!r} "
                     "(see `hermes openshell list`)")


def _age(ts) -> str:
    if not ts:
        return "-"
    minutes = int((time.time() - float(ts)) // 60)
    return f"{minutes // 60}h{minutes % 60:02d}m ago"


def _handle(args) -> int:
    from . import _terminal_config, _ttl_seconds, session_manager

    cfg = _terminal_config()
    manager = session_manager(cfg)
    cmd = getattr(args, "openshell_cmd", None) or "list"

    if cmd == "list":
        rows = manager.list()
        if not rows:
            print(f"No per-session sandboxes for profile {manager.owner!r}.")
            return 0
        print(f"{'NAME':<18} {'PHASE':<10} {'LAST USED':<14} KEY")
        for row in sorted(rows, key=lambda r: r["last_used"] or 0, reverse=True):
            print(f"{row['name']:<18} {str(row['phase']):<10} {_age(row['last_used']):<14} {row['key']}")
        return 0

    if cmd == "prune":
        ttl = _ttl_seconds(cfg) if args.ttl_hours is None else max(0.0, args.ttl_hours) * 3600
        gone = manager.prune(ttl, dry_run=args.dry_run)
        verb = "Would delete" if args.dry_run else "Deleted"
        print(f"{verb} {len(gone)} sandbox(es){': ' + ', '.join(gone) if gone else ''}")
        return 0

    if cmd == "rm":
        managed = {row["name"] for row in manager.list()}
        names = sorted(managed) if args.all else args.names
        unknown = [n for n in names if n not in managed]
        if unknown:
            print(f"Refusing: not a sandbox this profile manages: {', '.join(unknown)}")
            return 1
        for name in names:
            manager.cli.delete(name)
        manager.state.forget(names)
        print(f"Deleted {len(names)} sandbox(es)")
        return 0

    if cmd in ("download", "upload"):
        from . import _openshell_exe, _setting
        from .sessions import OpenShellError
        from .transfer import SandboxFiles
        try:
            name = resolve_target(args.target, manager.list(), _setting("sandbox", cfg))
        except ValueError as exc:
            print(exc)
            return 1
        files = SandboxFiles(_openshell_exe(), name, manager.cli.gateway)
        try:
            if cmd == "download":
                files.download(args.sandbox_path, args.dest)
                print(f"Downloaded {name}:{args.sandbox_path} -> {args.dest}")
            else:
                files.upload(args.local_path, args.dest, git_ignore=args.git_ignore)
                print(f"Uploaded {args.local_path} -> {name}:{args.dest or '(working directory)'}")
        except OpenShellError as exc:
            print(exc)
            return 1
        return 0

    if cmd in ("requests", "autopilot", "judge"):
        return _requests_cmd(cmd, args, cfg, manager)

    print(f"unknown subcommand {cmd!r}")
    return 2


def _requests_cmd(cmd: str, args, cfg: dict, manager) -> int:
    from hermes_constants import get_hermes_home

    from . import _openshell_exe, _setting
    from .autopilot import build_runner, network_item

    runner = build_runner(home=get_hermes_home(), exe=_openshell_exe(), gateway=manager.cli.gateway,
                          owner=manager.owner, cfg=cfg)
    rows = runner.fleet.sandboxes(fresh=True).get("sandboxes") or []
    name = ""
    if args.target:
        try:
            name = resolve_target(args.target, rows, _setting("sandbox", cfg))
        except ValueError as exc:
            print(exc)
            return 1

    if cmd == "autopilot":
        if not name:
            for row in rows:
                print(f"{row['name']:<18} {runner.autopilot.mode(row['name'])}")
            print(f"(default for new sandboxes: {runner.autopilot.default_mode})")
            from .autopilot import describe_judge, settings_from
            print(f"judge: {describe_judge(settings_from(cfg))}")
            return 0
        if args.mode:
            runner.autopilot.set_mode(name, args.mode)
        print(f"{name}: {runner.autopilot.mode(name)}")
        return 0

    if cmd == "judge":
        while True:
            for row in rows:
                if name and row["name"] != name:
                    continue
                if row.get("phase") != "Ready":
                    continue
                pending = runner.fleet.rules(row["name"], "pending").get("chunks") or []
                for chunk in pending:
                    v = runner.run_one(row, network_item(row["name"], chunk), force=True,
                                       mode=None if runner.autopilot.mode(row["name"]) != "off"
                                       else "advise")
                    if v:
                        print(f"{row['name']} {chunk['chunk_id'][:8]} {chunk.get('rule')}: "
                              f"{v.get('decision')}{' (applied)' if v.get('applied') else ''} "
                              f"- {v.get('reason')}")
                for record in runner.tools.for_sandbox(row["name"], status="pending"):
                    v = runner.run_one(row, dict(record), force=True,
                                       mode=None if runner.autopilot.mode(row["name"]) != "off"
                                       else "advise")
                    if v:
                        print(f"{row['name']} {record['id']} {record['kind']} {record['name']}: "
                              f"{v.get('decision')}{' (applied)' if v.get('applied') else ''} "
                              f"- {v.get('reason')}")
            if not args.watch:
                return 0
            time.sleep(max(5.0, args.interval))
            rows = runner.fleet.sandboxes(fresh=True).get("sandboxes") or []

    # requests
    shown = 0
    for row in rows:
        if (name and row["name"] != name) or row.get("phase") != "Ready":
            continue
        verdicts = runner.autopilot.verdicts_for(row["name"])
        chunks = runner.fleet.rules(row["name"], "pending").get("chunks") or []
        tools = runner.tools.for_sandbox(row["name"], status="pending")
        if not chunks and not tools:
            continue
        print(f"{row['name']}  autopilot={runner.autopilot.mode(row['name'])}  key={row.get('key')}")
        for c in chunks:
            v = verdicts.get(c["chunk_id"]) or {}
            eps = ", ".join(f"{e['host']}:{e['port']}" + (" " + " ".join(
                f"{a['method']} {a['path']}" for a in e["allows"]) if e.get("allows") else " [L4]")
                for e in c.get("endpoints") or [])
            print(f"  net  {c['chunk_id']}  {eps}  ({', '.join(c.get('binaries') or [])})"
                  + (f"\n       verdict: {v.get('decision')} - {v.get('reason')}" if v.get("decision") else ""))
            shown += 1
        for r in tools:
            v = verdicts.get(r["id"]) or {}
            detail = r.get("manager") or r.get("interpreter") or (
                f"{r.get('scope')} ({len(r.get('tools') or [])} tools)" if r.get("kind") == "tool_access" else ""
            )
            print(f"  {r['kind']:<11} {r['id']}  {r['name']}  {detail}"
                  + (f"\n              verdict: {v.get('decision')} - {v.get('reason')}" if v.get("decision") else ""))
            shown += 1
    if not shown:
        print("No pending requests.")
    return 0


def register_cli(ctx) -> None:
    ctx.register_cli_command(
        name="openshell",
        help="Manage this profile's per-session OpenShell sandboxes",
        setup_fn=_setup,
        handler_fn=_handle,
        description="List, prune (TTL), delete, or copy files to and from the sandboxes the openshell backend "
                    "created; review their pending requests and run the decision model.",
    )
