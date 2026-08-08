"""Scan command."""
from cyberops.core.engine import ScanEngine
from cyberops.utils.formatting import Formatter


def register(subparsers):
    parser = subparsers.add_parser("scan", help="Run a security scan")
    parser.add_argument("target", help="Target to scan")
    parser.add_argument("--profile", default="standard", 
                       choices=["quick", "standard", "web", "network", "full"],
                       help="Scan profile")
    parser.add_argument("--timeout", type=float, default=10.0, help="Timeout in seconds")
    parser.add_argument("--concurrency", type=int, default=50, help="Concurrency level")
    parser.set_defaults(func=run)


def run(args, formatter: Formatter) -> int:
    target = args.target

    if not args.json:
        formatter.print(f"Starting {args.profile} scan of {target}...")

    engine = ScanEngine()

    def progress(msg):
        if not args.json and not args.quiet:
            formatter.print_info(msg)

    options = {
        "timeout": args.timeout,
        "concurrency": args.concurrency,
    }

    try:
        result = engine.scan(target, profile=args.profile, progress_callback=progress, options=options)

        if args.json:
            print(__import__("json").dumps(result, indent=2, default=str))
        else:
            formatter.print_success(f"Scan complete (ID: {result['scan_id']})")
            formatter.print(f"Status: {result['status']}")
            formatter.print(f"Findings: {result['findings_count']}")
            formatter.print(f"Risk Score: {result['risk_score']['score']} ({result['risk_score']['rating']})")
            formatter.print(f"Duration: {result['duration_ms']}ms")

            if result["findings"]:
                formatter.print("")
                rows = []
                for f in result["findings"][:20]:
                    rows.append([f["severity"], f["confidence"], f["title"][:50]])
                formatter.print_table("Findings", ["Severity", "Confidence", "Title"], rows)

        return 0

    except Exception as e:
        if args.json:
            print(__import__("json").dumps({"error": str(e)}))
        else:
            formatter.print_error(f"Scan failed: {e}")
        return 1
