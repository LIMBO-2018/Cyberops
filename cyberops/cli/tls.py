"""TLS command."""
from typing import Dict, Any

from cyberops.scanners.tls import TLSScanner
from cyberops.utils.formatting import Formatter


def register(subparsers):
    parser = subparsers.add_parser("tls", help="TLS certificate analyzer")
    parser.add_argument("host", help="Host to analyze")
    parser.add_argument("--port", type=int, default=443, help="Port")
    parser.add_argument("--timeout", type=float, default=10.0, help="Timeout")
    parser.set_defaults(func=run)


def run(args, formatter: Formatter) -> int:
    scanner = TLSScanner(timeout=args.timeout)
    try:
        result = scanner.scan(args.host, args.port)

        if args.json:
            print(__import__("json").dumps(result, indent=2, default=str))
        else:
            formatter.print(f"TLS Analysis: {result.get('host')}:{result.get('port')}")
            if result.get("success"):
                cert = result.get("certificate", {})
                formatter.print_success(f"Version: {result.get('tls_version')}")
                formatter.print(f"Cipher: {result.get('cipher')}")
                formatter.print(f"Subject: {cert.get('subject', 'N/A')}")
                formatter.print(f"Issuer: {cert.get('issuer', 'N/A')}")
                days = cert.get("days_remaining")
                if days is not None:
                    if days < 0:
                        formatter.print_error(f"EXPIRED ({days} days)")
                    elif days < 30:
                        formatter.print_warning(f"Expires in {days} days")
                    else:
                        formatter.print(f"Expires in {days} days")
                if cert.get("self_signed"):
                    formatter.print_warning("Self-signed certificate")
            else:
                formatter.print_error(f"TLS Error: {result.get('error')}")
        return 0
    except Exception as e:
        if args.json:
            print(__import__("json").dumps({"error": str(e)}))
        else:
            formatter.print_error(f"TLS analysis failed: {e}")
        return 1
