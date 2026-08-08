"""Scan history command."""
from typing import Optional, List

from cyberops.storage.repositories import scan_repo
from cyberops.utils.formatting import Formatter


def register(subparsers):
    parser = subparsers.add_parser("history", help="Scan history")
    sub = parser.add_subparsers(dest="history_cmd")
    sub.add_parser("list", help="List scans")
    p_show = sub.add_parser("show", help="Show scan details")
    p_show.add_argument("id", type=int)
    p_del = sub.add_parser("delete", help="Delete scan")
    p_del.add_argument("id", type=int)
    parser.set_defaults(func=run)


def run(args, formatter: Formatter) -> int:
    cmd = getattr(args, "history_cmd", "list")

    if cmd == "list" or cmd is None:
        scans = scan_repo.get_all()
        if args.json:
            print(__import__("json").dumps([s.to_dict() for s in scans], indent=2))
        else:
            formatter.print(f"Scan History: {len(scans)} scans")
            rows = [[s.id, s.target, s.profile, s.status, s.finding_count, s.risk_score] for s in scans[:50]]
            formatter.print_table("Scans", ["ID", "Target", "Profile", "Status", "Findings", "Risk"], rows)

    elif cmd == "show":
        scan = scan_repo.get_by_id(args.id)
        if not scan:
            formatter.print_error("Scan not found")
            return 1
        if args.json:
            print(__import__("json").dumps(scan.to_dict(), indent=2))
        else:
            formatter.print(f"Scan #{scan.id}")
            for k, v in scan.to_dict().items():
                formatter.print(f"  {k}: {v}")

    elif cmd == "delete":
        scan_repo.delete(args.id)
        formatter.print_success(f"Deleted scan #{args.id}")

    return 0
