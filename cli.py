"""``hermes openshell ...``: inspect and reap per-session sandboxes of this profile."""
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

    print(f"unknown subcommand {cmd!r}")
    return 2


def register_cli(ctx) -> None:
    ctx.register_cli_command(
        name="openshell",
        help="Manage this profile's per-session OpenShell sandboxes",
        setup_fn=_setup,
        handler_fn=_handle,
        description="List, prune (TTL) or delete the sandboxes the openshell backend created.",
    )
