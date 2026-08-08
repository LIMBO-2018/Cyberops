"""Web analyzer command."""
from cyberops.scanners.web import WebScanner
from cyberops.utils.formatting import Formatter


def register(subparsers):
    parser = subparsers.add_parser("web", help="Analyze a web target")
    parser.add_argument("url", help="URL to analyze")
    parser.add_argument("--timeout", type=float, default=10.0, help="Timeout")
    parser.set_defaults(func=run)


def run(args, formatter: Formatter) -> int:
    scanner = WebScanner(timeout=args.timeout)

    try:
        result = scanner.scan(args.url)

        if args.json:
            print(__import__("json").dumps(result, indent=2, default=str))
        else:
            formatter.print(f"Web Analysis: {result['url']}")
            formatter.print("")

            http = result.get("http", {})
            if http.get("success"):
                formatter.print_success(f"HTTP {http['status']} in {http.get('response_time_ms', 0):.1f}ms")
                formatter.print(f"Content-Type: {http.get('content_type', 'N/A')}")
                formatter.print(f"Content-Length: {http.get('content_length', 0)} bytes")
                formatter.print(f"Final URL: {http.get('url', args.url)}")
            else:
                formatter.print_error(f"HTTP Error: {http.get('error', 'Unknown')}")

            dns = result.get("dns", {})
            if dns.get("resolved"):
                formatter.print("")
                formatter.print("DNS Resolution:")
                for ip in dns.get("ipv4", []):
                    formatter.print(f"  IPv4: {ip}")
                for ip in dns.get("ipv6", []):
                    formatter.print(f"  IPv6: {ip}")

            tls = result.get("tls")
            if tls:
                formatter.print("")
                if tls.get("success"):
                    formatter.print_success(f"TLS: {tls.get('tls_version', 'Unknown')}")
                    cert = tls.get("certificate", {})
                    days = cert.get("days_remaining")
                    if days is not None:
                        if days < 0:
                            formatter.print_error(f"Certificate EXPIRED ({days} days)")
                        elif days < 30:
                            formatter.print_warning(f"Certificate expires in {days} days")
                        else:
                            formatter.print(f"Certificate expires in {days} days")
                else:
                    formatter.print_error(f"TLS Error: {tls.get('error', 'Unknown')}")

            if result.get("https_available"):
                formatter.print_warning("HTTP URL - HTTPS is also available")

        return 0

    except Exception as e:
        if args.json:
            print(__import__("json").dumps({"error": str(e)}))
        else:
            formatter.print_error(f"Web analysis failed: {e}")
        return 1
