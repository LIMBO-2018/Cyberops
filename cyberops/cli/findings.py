"""Findings command."""
from typing import Optional, List

from cyberops.storage.repositories import finding_repo
from cyberops.utils.formatting import Formatter


def register(subparsers):
    parser = subparsers.add_parser("findings", help="Security findings")
    sub = parser.add_subparsers(dest="findings_cmd")

    sub.add_parser("list", help="List findings")
    p_show = sub.add_parser("show", help="Show finding")
    p_show.add_argument("id", type=int)
    p_upd = sub.add_parser("update", help="Update finding status")
    p_upd.add_argument("id", type=int)
    p_upd.add_argument("--status", required=True, choices=["OPEN", "CONFIRMED", "ACCEPTED_RISK", "RESOLVED", "FALSE_POSITIVE"])

    parser.set_defaults(func=run)


def run(args, formatter: Formatter) -> int:
    cmd = getattr(args, "findings_cmd", "list")

    if cmd == "list" or cmd is None:
        findings = finding_repo.get_all()
        if args.json:
            print(__import__("json").dumps([f.to_dict() for f in findings], indent=2))
        else:
            formatter.print(f"Findings: {len(findings)}")
            rows = [[f.id, f.severity, f.confidence, f.title[:40], f.status] for f in findings[:50]]
            formatter.print_table("Findings", ["ID", "Severity", "Confidence", "Title", "Status"], rows)

    elif cmd == "show":
        row = finding_repo.db.execute_one("SELECT * FROM findings WHERE id = ?", (args.id,))
        if not row:
            formatter.print_error("Finding not found")
            return 1
        from cyberops.core.models import Finding
        finding = Finding(**{k: row[k] for k in row.keys()})
        if args.json:
            print(__import__("json").dumps(finding.to_dict(), indent=2))
        else:
            formatter.print(f"Finding #{finding.id}")
            for k, v in finding.to_dict().items():
                formatter.print(f"  {k}: {v}")

    elif cmd == "update":
        finding_repo.update_status(args.id, args.status)
        formatter.print_success(f"Updated finding #{args.id} to {args.status}")

    return 0
