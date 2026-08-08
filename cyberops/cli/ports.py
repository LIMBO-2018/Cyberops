"""Port scanner command."""
from cyberops.scanners.ports import PortScanner
from cyberops.utils.formatting import Formatter


def register(subparsers):
    parser = subparsers.add_parser("ports", help="TCP port scanner")
    parser.add_argument("host", help="Host to scan")
    parser.add_argument("--profile", default="common", choices=["quick", "common", "web"],
                       help="Port profile")
    parser.add_argument("--ports", help="Custom ports (comma-separated)")
    parser.add_argument("--timeout", type=float, default=2.0, help="Timeout per port")
    parser.add_argument("--concurrency", type=int, default=100, help="Concurrency")
    parser.set_defaults(func=run)


def run(args, formatter: Formatter) -> int:
    scanner = PortScanner(timeout=args.timeout, concurrency=args.concurrency)

    if args.ports:
        ports = [int(p.strip()) for p in args.ports.split(",")]
    else:
        ports = PortScanner.get_profile_ports(args.profile)

    if not args.json:
        formatter.print(f"Scanning {args.host} - {len(ports)} ports (profile: {args.profile})")

    def progress(current, total):
        if not args.json and not args.quiet and current % 10 == 0:
            formatter.print(f"  Progress: {current}/{total}")

    try:
        result = scanner.scan(args.host, ports, progress_callback=progress)

        if args.json:
            print(__import__("json").dumps(result, indent=2, default=str))
        else:
            formatter.print_success(f"Scan complete - {result['open_ports']} open ports found")

            open_results = [r for r in result["results"] if r["state"] == "open"]
            if open_results:
                rows = []
                for r in open_results:
                    rows.append([r["port"], r["state"], r["service"], f"{r.get('response_time_ms', 0):.1f}ms"])
                formatter.print_table("Open Ports", ["Port", "State", "Service", "Time"], rows)

            formatter.print("")
            formatter.print(f"Method: {result['method']}")

        return 0

    except Exception as e:
        if args.json:
            print(__import__("json").dumps({"error": str(e)}))
        else:
            formatter.print_error(f"Port scan failed: {e}")
        return 1
