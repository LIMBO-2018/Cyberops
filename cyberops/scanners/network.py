"""Network discovery using unprivileged TCP checks."""
import socket
import ipaddress
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Any, Optional
import time

from cyberops.utils.networking import check_tcp_port, get_local_ips, get_gateway
from cyberops.utils.platform import PLATFORM
from cyberops.core.exceptions import NetworkError


class NetworkScanner:
    """Network host discovery without raw sockets or ICMP."""

    DEFAULT_PORTS = [80, 443, 22, 53, 445, 139, 8080, 8443]

    def __init__(self, timeout: float = 2.0, concurrency: int = 50):
        self.timeout = timeout
        self.concurrency = concurrency

    def discover(self, cidr: str, ports: Optional[List[int]] = None, 
                 progress_callback=None) -> Dict[str, Any]:
        """Discover hosts in a CIDR range using TCP connectivity."""
        try:
            network = ipaddress.ip_network(cidr.strip(), strict=False)
        except ValueError as e:
            raise NetworkError(f"Invalid CIDR: {cidr}") from e

        target_ports = ports or self.DEFAULT_PORTS
        hosts = list(network.hosts())
        total = len(hosts)

        if total > 1024:
            raise NetworkError(f"Network too large ({total} hosts). Max 1024 hosts allowed.")

        discovered = []
        scanned = 0

        with ThreadPoolExecutor(max_workers=self.concurrency) as executor:
            futures = {}
            for host in hosts:
                host_str = str(host)
                for port in target_ports:
                    future = executor.submit(check_tcp_port, host_str, port, self.timeout)
                    futures[future] = (host_str, port)

            host_status = {}
            for future in as_completed(futures):
                host_str, port = futures[future]
                scanned += 1
                try:
                    is_open, response_time = future.result()
                    if is_open:
                        if host_str not in host_status:
                            host_status[host_str] = {
                                "ip": host_str,
                                "open_ports": [],
                                "response_time_ms": response_time,
                            }
                        host_status[host_str]["open_ports"].append(port)
                except Exception:
                    pass

                if progress_callback and scanned % 10 == 0:
                    progress_callback(scanned, total)

        discovered = list(host_status.values())

        return {
            "network": str(network),
            "total_hosts": total,
            "scanned_combinations": scanned,
            "discovered_hosts": len(discovered),
            "method": "TCP-based discovery (unprivileged)",
            "hosts": discovered,
        }

    def local_info(self) -> Dict[str, Any]:
        """Get local network information."""
        ips = get_local_ips()
        gateway = get_gateway()

        return {
            "local_ips": ips,
            "gateway": gateway or "Gateway information unavailable on this device",
            "hostname": socket.gethostname(),
            "platform": PLATFORM.to_dict(),
        }
