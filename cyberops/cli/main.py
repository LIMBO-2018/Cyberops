"""Main CLI entry point for CyberOps."""
import sys
import argparse
from pathlib import Path

from cyberops import __version__
from cyberops.utils.platform import PLATFORM
from cyberops.utils.formatting import Formatter
from cyberops.core.config import CONFIG
from cyberops.core.logging import logger

# Import command modules
from cyberops.cli import doctor, scan, recon, dns as dns_cmd, network, ports, web, tls as tls_cmd
from cyberops.cli import headers, crawl, assets, findings, history, diff, reports, config as config_cmd


def create_parser() -> argparse.ArgumentParser:
    """Create the main argument parser."""
    parser = argparse.ArgumentParser(
        prog="cyberops",
        description="CYBEROPS - Termux Native Cybersecurity Toolkit",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  cyberops doctor                    Check environment
  cyberops scan example.com          Run standard scan
  cyberops dns example.com           DNS lookup
  cyberops web https://example.com   Web analysis
  cyberops tls example.com           TLS certificate check
  cyberops ports 192.168.1.1         Port scan
  cyberops network                   Show local network info
  cyberops network discover 192.168.1.0/24  Host discovery
  cyberops crawl https://example.com Web crawler
  cyberops assets list               List assets
  cyberops findings list             List findings
  cyberops history                   Scan history
  cyberops report 1 --format html    Generate report
  cyberops diff 1 2                  Compare scans
        """
    )

    parser.add_argument("--version", action="store_true", help="Show version")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    parser.add_argument("--quiet", action="store_true", help="Quiet mode")
    parser.add_argument("--debug", action="store_true", help="Debug mode")

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # Register all commands
    doctor.register(subparsers)
    scan.register(subparsers)
    recon.register(subparsers)
    dns_cmd.register(subparsers)
    network.register(subparsers)
    ports.register(subparsers)
    web.register(subparsers)
    tls_cmd.register(subparsers)
    headers.register(subparsers)
    crawl.register(subparsers)
    assets.register(subparsers)
    findings.register(subparsers)
    history.register(subparsers)
    diff.register(subparsers)
    reports.register(subparsers)
    config_cmd.register(subparsers)

    return parser


def main():
    """Main entry point."""
    parser = create_parser()
    args = parser.parse_args()

    # Setup debug logging if requested
    if args.debug:
        import logging
        logger.setLevel(logging.DEBUG)

    # Version flag
    if args.version:
        print(f"CyberOps {__version__}")
        print(f"Platform: {PLATFORM.system} / {PLATFORM.machine}")
        print(f"Python: {PLATFORM.python_version}")
        if PLATFORM.is_termux:
            print("Environment: Termux detected")
        if PLATFORM.is_android:
            print("Environment: Android detected")
        return 0

    # No command - show help
    if not args.command:
        formatter = Formatter(use_rich=not args.json, json_mode=args.json, quiet=args.quiet)

        if not args.json:
            formatter.print("╔══════════════════════════════════════╗")
            formatter.print("║           CYBEROPS                   ║")
            formatter.print("║   Termux Cybersecurity Toolkit       ║")
            formatter.print("╚══════════════════════════════════════╝")
            formatter.print("")
            formatter.print(f"Version: {__version__}")
            formatter.print(f"Platform: {PLATFORM.system} / {PLATFORM.machine}")
            formatter.print(f"Python: {PLATFORM.python_version}")
            if PLATFORM.is_termux:
                formatter.print("Environment: Termux")
            formatter.print("")
            formatter.print("Available commands:")
            formatter.print("  doctor     Environment check")
            formatter.print("  scan       Run security scan")
            formatter.print("  recon      Reconnaissance")
            formatter.print("  dns        DNS lookup")
            formatter.print("  network    Network information")
            formatter.print("  ports      Port scanner")
            formatter.print("  web        Web analyzer")
            formatter.print("  tls        TLS analyzer")
            formatter.print("  headers    Security headers")
            formatter.print("  crawl      Web crawler")
            formatter.print("  assets     Asset inventory")
            formatter.print("  findings   Security findings")
            formatter.print("  history    Scan history")
            formatter.print("  diff       Compare scans")
            formatter.print("  report     Generate reports")
            formatter.print("  config     Configuration")
            formatter.print("")
            formatter.print("Use 'cyberops <command> --help' for details")
        else:
            print(__import__("json").dumps({
                "name": "CyberOps",
                "version": __version__,
                "platform": PLATFORM.to_dict(),
                "commands": [
                    "doctor", "scan", "recon", "dns", "network", "ports",
                    "web", "tls", "headers", "crawl", "assets", "findings",
                    "history", "diff", "report", "config"
                ]
            }, indent=2))
        return 0

    # Execute command
    try:
        formatter = Formatter(use_rich=not args.json, json_mode=args.json, quiet=args.quiet)

        command_map = {
            "doctor": doctor.run,
            "scan": scan.run,
            "recon": recon.run,
            "dns": dns_cmd.run,
            "network": network.run,
            "ports": ports.run,
            "web": web.run,
            "tls": tls_cmd.run,
            "headers": headers.run,
            "crawl": crawl.run,
            "assets": assets.run,
            "findings": findings.run,
            "history": history.run,
            "diff": diff.run,
            "report": reports.run,
            "config": config_cmd.run,
        }

        if args.command in command_map:
            return command_map[args.command](args, formatter) or 0
        else:
            formatter.print_error(f"Unknown command: {args.command}")
            return 1

    except KeyboardInterrupt:
        if not args.json:
            print("\n^C")
            print("Operation cancelled.")
        return 130
    except Exception as e:
        if args.debug:
            import traceback
            traceback.print_exc()
        else:
            formatter = Formatter(use_rich=not args.json, json_mode=args.json, quiet=args.quiet)
            formatter.print_error(f"{e}")
            formatter.print_info("Use --debug for detailed traceback")
        return 1


if __name__ == "__main__":
    sys.exit(main())
