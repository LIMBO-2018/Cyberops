"""Recon command - alias for scan."""
from cyberops.cli.scan import run as scan_run


def register(subparsers):
    parser = subparsers.add_parser("recon", help="Run reconnaissance scan")
    parser.add_argument("target", help="Target to recon")
    parser.add_argument("--profile", default="standard", 
                       choices=["quick", "standard", "web", "network", "full"],
                       help="Scan profile")
    parser.add_argument("--timeout", type=float, default=10.0, help="Timeout in seconds")
    parser.set_defaults(func=run)


def run(args, formatter):
    return scan_run(args, formatter)
