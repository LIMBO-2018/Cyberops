"""Report generation command."""
from typing import Optional

from cyberops.reports.html import HTMLReport
from cyberops.reports.json import JSONReport
from cyberops.reports.markdown import MarkdownReport
from cyberops.storage.repositories import scan_repo
from cyberops.utils.formatting import Formatter


def register(subparsers):
    parser = subparsers.add_parser("report", help="Generate reports")
    parser.add_argument("scan_id", type=int, help="Scan ID")
    parser.add_argument("--format", default="html", choices=["html", "json", "markdown"],
                       help="Report format")
    parser.add_argument("--output", "-o", help="Output file")
    parser.set_defaults(func=run)


def run(args, formatter: Formatter) -> int:
    scan = scan_repo.get_by_id(args.scan_id)
    if not scan:
        formatter.print_error(f"Scan {args.scan_id} not found")
        return 1

    try:
        if args.format == "html":
            report = HTMLReport().generate(args.scan_id)
        elif args.format == "json":
            report = JSONReport().generate(args.scan_id)
        else:
            report = MarkdownReport().generate(args.scan_id)

        if args.output:
            with open(args.output, "w") as f:
                f.write(report)
            formatter.print_success(f"Report saved to {args.output}")
        else:
            print(report)

        return 0
    except Exception as e:
        formatter.print_error(f"Report generation failed: {e}")
        return 1
