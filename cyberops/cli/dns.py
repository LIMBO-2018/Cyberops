"""DNS command."""
from cyberops.scanners.dns import DNSScanner
from cyberops.utils.formatting import Formatter


def register(subparsers):
    parser = subparsers.add_parser("dns", help="DNS lookup and analysis")
    parser.add_argument("domain", help="Domain to query")
    parser.add_argument("--type", default="A,AAAA,MX,NS,TXT", help="Record types (comma-separated)")
    parser.set_defaults(func=run)


def run(args, formatter: Formatter) -> int:
    scanner = DNSScanner()
    types = [t.strip().upper() for t in args.type.split(",")]

    try:
        result = scanner.scan(args.domain, types)

        if args.json:
            print(__import__("json").dumps(result, indent=2, default=str))
        else:
            formatter.print(f"DNS Results for {result['domain']}")
            formatter.print(f"Backend: {result['backend']}")
            formatter.print("")

            for record in result["records"]:
                if record["values"]:
                    formatter.print(f"[{record['type']}] {record['domain']}")
                    for value in record["values"]:
                        formatter.print(f"  → {value}")

            analysis = result.get("analysis", {})
            if analysis.get("spf"):
                formatter.print("")
                formatter.print(f"SPF: {analysis['spf']['policy']}")
            if analysis.get("dmarc"):
                formatter.print(f"DMARC: {analysis['dmarc']['policy']}")
            if analysis.get("warnings"):
                formatter.print("")
                for warning in analysis["warnings"]:
                    formatter.print_warning(warning)

        return 0

    except Exception as e:
        if args.json:
            print(__import__("json").dumps({"error": str(e)}))
        else:
            formatter.print_error(f"DNS query failed: {e}")
        return 1
