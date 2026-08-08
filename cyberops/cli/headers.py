"""Security headers command."""
from typing import Dict, Any, List

from cyberops.analyzers.headers import HeaderAnalyzer
from cyberops.utils.networking import safe_request
from cyberops.utils.formatting import Formatter


def register(subparsers):
    parser = subparsers.add_parser("headers", help="Analyze security headers")
    parser.add_argument("url", help="URL to analyze")
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.set_defaults(func=run)


def run(args, formatter: Formatter) -> int:
    try:
        result = safe_request(args.url, timeout=args.timeout)
        if not result.get("success"):
            formatter.print_error(f"Request failed: {result.get('error')}")
            return 1

        analyzer = HeaderAnalyzer()
        findings = analyzer.analyze(result.get("headers", {}), args.url)

        if args.json:
            print(__import__("json").dumps(findings, indent=2))
        else:
            formatter.print(f"Security Headers: {args.url}")
            formatter.print(f"Status: {result.get('status')}")
            formatter.print("")
            for f in findings:
                sev = f["severity"]
                if sev in ("HIGH", "CRITICAL"):
                    formatter.print_error(f"[{sev}] {f['title']}")
                elif sev == "MEDIUM":
                    formatter.print_warning(f"[{sev}] {f['title']}")
                else:
                    formatter.print_info(f"[{sev}] {f['title']}")
                formatter.print(f"  Evidence: {f['evidence']}")
                if f.get("recommendation"):
                    formatter.print(f"  Recommendation: {f['recommendation']}")
                formatter.print("")
        return 0
    except Exception as e:
        if args.json:
            print(__import__("json").dumps({"error": str(e)}))
        else:
            formatter.print_error(f"Header analysis failed: {e}")
        return 1
