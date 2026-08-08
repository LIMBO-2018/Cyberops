"""Network command."""
from cyberops.scanners.network import NetworkScanner
from cyberops.utils.formatting import Formatter


def register(subparsers):
    parser = subparsers.add_parser("network", help="Network information and discovery")
    parser.add_argument("discover", nargs="?", help="CIDR to discover (e.g., 192.168.1.0/24)")
    parser.add_argument("--ports", help="Ports to check (comma-separated)")
    parser.add_argument("--timeout", type=float, default=2.0, help="Timeout per port")
    parser.add_argument("--concurrency", type=int, default=50, help="Concurrency")
    parser.set_defaults(func=run)


def run(args, formatter: Formatter) -> int:
    scanner = NetworkScanner(timeout=args.timeout, concurrency=args.concurrency)

    if args.discover:
        # Host discovery mode
        ports = None
        if args.ports:
            ports = [int(p.strip()) for p in args.ports.split(",")]

        if not args.json:
            formatter.print(f"Discovering hosts in {args.discover}...")
            formatter.print("Method: TCP-based discovery (unprivileged)")

        def progress(current, total):
            if not args.json and not args.quiet:
                formatter.print(f"  Progress: {current}/{total}")

        try:
            result = scanner.discover(args.discover, ports=ports, progress_callback=progress)

            if args.json:
                print(__import__("json").dumps(result, indent=2, default=str))
            else:
                formatter.print_success(f"Found {result['discovered_hosts']} hosts")
                for host in result["hosts"]:
                    formatter.print(f"  {host['ip']} - Open ports: {host['open_ports']}")

            return 0

        except Exception as e:
            if args.json:
                print(__import__("json").dumps({"error": str(e)}))
            else:
                formatter.print_error(f"Discovery failed: {e}")
            return 1

    else:
        # Local info mode
        info = scanner.local_info()

        if args.json:
            print(__import__("json").dumps(info, indent=2, default=str))
        else:
            formatter.print("Local Network Information")
            formatter.print("")
            formatter.print(f"Hostname: {info['hostname']}")
            formatter.print("")
            formatter.print("Local IPs:")
            for ip in info["local_ips"]["ipv4"]:
                formatter.print(f"  IPv4: {ip}")
            for ip in info["local_ips"]["ipv6"]:
                formatter.print(f"  IPv6: {ip}")
            formatter.print("")
            gw = info["gateway"]
            if isinstance(gw, str) and "unavailable" not in gw.lower():
                formatter.print(f"Gateway: {gw}")
            else:
                formatter.print_info(str(gw))

        return 0
