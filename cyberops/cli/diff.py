"""Scan diff command."""
from typing import Dict, List, Any, Set

from cyberops.storage.repositories import scan_repo, port_repo, dns_repo, finding_repo
from cyberops.utils.formatting import Formatter


def register(subparsers):
    parser = subparsers.add_parser("diff", help="Compare two scans")
    parser.add_argument("old_id", type=int, help="Old scan ID")
    parser.add_argument("new_id", type=int, help="New scan ID")
    parser.set_defaults(func=run)


def run(args, formatter: Formatter) -> int:
    old_scan = scan_repo.get_by_id(args.old_id)
    new_scan = scan_repo.get_by_id(args.new_id)

    if not old_scan or not new_scan:
        formatter.print_error("One or both scans not found")
        return 1

    old_ports = {p.port: p for p in port_repo.get_by_scan(args.old_id)}
    new_ports = {p.port: p for p in port_repo.get_by_scan(args.new_id)}

    old_dns = {f"{r.domain}:{r.record_type}": r for r in dns_repo.get_by_scan(args.old_id)}
    new_dns = {f"{r.domain}:{r.record_type}": r for r in dns_repo.get_by_scan(args.new_id)}

    diff_result = {
        "ports": {"new": [], "removed": [], "changed": [], "unchanged": []},
        "dns": {"new": [], "removed": [], "unchanged": []},
    }

    # Port diff
    all_ports = set(old_ports.keys()) | set(new_ports.keys())
    for port in sorted(all_ports):
        if port in new_ports and port not in old_ports:
            diff_result["ports"]["new"].append({"port": port, "service": new_ports[port].service})
        elif port in old_ports and port not in new_ports:
            diff_result["ports"]["removed"].append({"port": port, "service": old_ports[port].service})
        elif port in old_ports and port in new_ports:
            if old_ports[port].state != new_ports[port].state:
                diff_result["ports"]["changed"].append({
                    "port": port,
                    "old": old_ports[port].state,
                    "new": new_ports[port].state,
                })
            else:
                diff_result["ports"]["unchanged"].append({"port": port, "state": new_ports[port].state})

    if args.json:
        print(__import__("json").dumps(diff_result, indent=2))
    else:
        formatter.print(f"Diff: Scan #{args.old_id} → #{args.new_id}")
        formatter.print("")
        formatter.print("Ports:")
        for p in diff_result["ports"]["new"]:
            formatter.print_success(f"  + NEW: {p['port']}/{p['service']}")
        for p in diff_result["ports"]["removed"]:
            formatter.print_error(f"  - REMOVED: {p['port']}/{p['service']}")
        for p in diff_result["ports"]["changed"]:
            formatter.print_warning(f"  ~ CHANGED: {p['port']} ({p['old']} → {p['new']})")

    return 0
