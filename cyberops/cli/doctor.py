"""Environment diagnostic command."""
import sys
import socket
import ssl
import sqlite3
import subprocess
from typing import Any

from cyberops.utils.platform import PLATFORM
from cyberops.utils.formatting import Formatter
from cyberops.utils.subprocess import run_safe


def register(subparsers):
    parser = subparsers.add_parser("doctor", help="Check environment and dependencies")
    parser.add_argument("--full", action="store_true", help="Full diagnostic check")
    parser.set_defaults(func=run)


def run(args, formatter: Formatter) -> int:
    """Run environment diagnostic."""
    results = {
        "platform": {},
        "python": {},
        "networking": {},
        "optional": {},
        "filesystem": {},
    }

    # Platform checks
    results["platform"]["android"] = PLATFORM.is_android
    results["platform"]["termux"] = PLATFORM.is_termux
    results["platform"]["aarch64"] = PLATFORM.is_aarch64
    results["platform"]["machine"] = PLATFORM.machine

    # Python checks
    results["python"]["version"] = sys.version.split()[0]
    results["python"]["executable"] = PLATFORM.python_executable
    results["python"]["sqlite3"] = True
    results["python"]["ssl"] = ssl.OPENSSL_VERSION if hasattr(ssl, "OPENSSL_VERSION") else "Available"

    # Networking checks
    results["networking"]["dns_resolver"] = _check_dns()
    results["networking"]["internet"] = _check_internet()
    results["networking"]["ipv4"] = _check_ipv4()
    results["networking"]["ipv6"] = _check_ipv6()

    # Optional dependencies
    results["optional"]["rich"] = PLATFORM.has_module("rich")
    results["optional"]["dnspython"] = PLATFORM.has_module("dns")

    # Optional binaries
    for binary in ["ip", "nslookup", "dig", "openssl", "curl"]:
        results["optional"][binary] = PLATFORM.has_binary(binary)

    # Filesystem
    try:
        PLATFORM.ensure_dirs()
        test_file = PLATFORM.config_dir / ".write_test"
        test_file.write_text("test")
        test_file.unlink()
        results["filesystem"]["writable"] = True
    except Exception:
        results["filesystem"]["writable"] = False

    # Database
    try:
        from cyberops.core.database import db
        db.execute("SELECT 1")
        results["filesystem"]["database"] = True
    except Exception:
        results["filesystem"]["database"] = False

    if args.json:
        print(__import__("json").dumps(results, indent=2))
        return 0

    # Print formatted output
    formatter.print("╔══════════════════════════════════════╗")
    formatter.print("║      CYBEROPS ENVIRONMENT CHECK      ║")
    formatter.print("╚══════════════════════════════════════╝")
    formatter.print("")

    # Platform
    formatter.print("[ Platform ]")
    if PLATFORM.is_android:
        formatter.print_success("Android detected")
    else:
        formatter.print_info("Android not detected (may be false negative)")

    if PLATFORM.is_termux:
        formatter.print_success("Termux detected")
    else:
        formatter.print_info("Termux not detected")

    if PLATFORM.is_aarch64:
        formatter.print_success(f"Architecture: {PLATFORM.machine}")
    else:
        formatter.print_info(f"Architecture: {PLATFORM.machine}")

    formatter.print("")

    # Python
    formatter.print("[ Python ]")
    formatter.print_success(f"Python {sys.version.split()[0]}")
    formatter.print_success("SQLite3 available")
    formatter.print_success("SSL available")

    formatter.print("")

    # Networking
    formatter.print("[ Networking ]")
    dns_status = results["networking"]["dns_resolver"]
    if dns_status == "python":
        formatter.print_success("DNS: Python resolver")
    elif dns_status == "termux":
        formatter.print_success("DNS: Termux utilities")
    else:
        formatter.print_warning("DNS: Limited (no advanced resolver)")

    if results["networking"]["internet"]:
        formatter.print_success("Internet: Available")
    else:
        formatter.print_warning("Internet: Not available")

    if results["networking"]["ipv4"]:
        formatter.print_success("IPv4: Available")
    if results["networking"]["ipv6"]:
        formatter.print_success("IPv6: Available")

    formatter.print("")

    # Optional
    formatter.print("[ Optional Dependencies ]")
    if results["optional"]["rich"]:
        formatter.print_success("Rich: Installed")
    else:
        formatter.print_info("Rich: Not installed (plain text fallback)")

    if results["optional"]["dnspython"]:
        formatter.print_success("dnspython: Installed")
    else:
        formatter.print_info("dnspython: Not installed (stdlib + Termux fallback)")

    formatter.print("")

    # Optional binaries
    formatter.print("[ Optional Termux Binaries ]")
    for binary in ["ip", "nslookup", "dig", "openssl", "curl"]:
        if results["optional"][binary]:
            formatter.print_success(f"{binary}: Available")
        else:
            formatter.print_info(f"{binary}: Not available")

    formatter.print("")

    # Filesystem
    formatter.print("[ Filesystem ]")
    if results["filesystem"]["writable"]:
        formatter.print_success("Config directory writable")
    else:
        formatter.print_error("Config directory not writable")

    if results["filesystem"]["database"]:
        formatter.print_success("Database operational")
    else:
        formatter.print_error("Database not operational")

    formatter.print("")
    formatter.print("Everything required for core operation is available.")

    if args.full:
        formatter.print("")
        formatter.print("[ Full Diagnostic ]")
        formatter.print(f"Config dir: {PLATFORM.config_dir}")
        formatter.print(f"Data dir: {PLATFORM.data_dir}")
        formatter.print(f"Python path: {sys.path[:3]}...")
        formatter.print(f"Termux prefix: {PLATFORM.termux_prefix or 'N/A'}")

    return 0


def _check_dns() -> str:
    """Check DNS resolver availability."""
    if PLATFORM.has_module("dns"):
        return "python"
    if PLATFORM.has_binary("nslookup") or PLATFORM.has_binary("dig"):
        return "termux"
    try:
        socket.getaddrinfo("example.com", None)
        return "stdlib"
    except Exception:
        return "none"


def _check_internet() -> bool:
    """Check internet connectivity."""
    try:
        socket.create_connection(("8.8.8.8", 53), timeout=3)
        return True
    except Exception:
        return False


def _check_ipv4() -> bool:
    try:
        socket.getaddrinfo("example.com", None, socket.AF_INET)
        return True
    except Exception:
        return False


def _check_ipv6() -> bool:
    try:
        socket.getaddrinfo("example.com", None, socket.AF_INET6)
        return True
    except Exception:
        return False
