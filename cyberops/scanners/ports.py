"""TCP port scanner using standard library sockets."""
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Any, Optional
import time

from cyberops.utils.networking import check_tcp_port
from cyberops.core.exceptions import NetworkError


# Common service mappings
COMMON_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    993: "IMAPS", 995: "POP3S", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 6379: "Redis", 8080: "HTTP-alt", 8443: "HTTPS-alt",
    9200: "Elasticsearch", 27017: "MongoDB",
}

COMMON_PORT_LIST = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995, 
                    3306, 3389, 5432, 6379, 8080, 8443]

WEB_PORT_LIST = [80, 443, 8080, 8443, 8000, 8008, 8081, 8888]


class PortScanner:
    """Unprivileged TCP port scanner."""

    def __init__(self, timeout: float = 2.0, concurrency: int = 100):
        self.timeout = timeout
        self.concurrency = min(concurrency, 200)  # Cap at 200

    def scan(self, host: str, ports: List[int], grab_banner: bool = False,
             progress_callback=None) -> Dict[str, Any]:
        """Scan ports on a host."""
        host = host.strip()
        if not host:
            raise NetworkError("Empty host provided")

        results = []
        total = len(ports)
        scanned = 0

        with ThreadPoolExecutor(max_workers=self.concurrency) as executor:
            futures = {executor.submit(self._scan_port, host, port, grab_banner): port 
                      for port in ports}

            for future in as_completed(futures):
                port = futures[future]
                scanned += 1
                try:
                    result = future.result()
                    results.append(result)
                except Exception as e:
                    results.append({
                        "host": host, "port": port, "state": "error",
                        "service": COMMON_SERVICES.get(port, "UNKNOWN"),
                        "banner": "", "response_time_ms": None,
                        "error": str(e),
                    })

                if progress_callback and scanned % 5 == 0:
                    progress_callback(scanned, total)

        # Sort by port number
        results.sort(key=lambda x: x["port"])

        open_count = sum(1 for r in results if r["state"] == "open")

        return {
            "host": host,
            "total_ports": total,
            "open_ports": open_count,
            "method": "TCP connect scan (unprivileged)",
            "results": results,
        }

    def _scan_port(self, host: str, port: int, grab_banner: bool) -> Dict[str, Any]:
        """Scan a single port."""
        is_open, response_time = check_tcp_port(host, port, self.timeout)

        service = COMMON_SERVICES.get(port, "UNKNOWN")
        banner = ""

        if is_open and grab_banner:
            banner = self._safe_banner_grab(host, port)

        return {
            "host": host,
            "port": port,
            "state": "open" if is_open else "closed",
            "service": service,
            "banner": banner,
            "response_time_ms": response_time,
            "error": "",
        }

    def _safe_banner_grab(self, host: str, port: int) -> str:
        """Perform minimal safe banner grab."""
        try:
            sock = socket.create_connection((host, port), timeout=self.timeout)

            if port in (80, 8080, 8000, 8008):
                # HTTP banner grab
                sock.send(b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")
                data = sock.recv(1024)
                sock.close()
                return data.decode("utf-8", errors="ignore").strip()[:200]

            elif port in (443, 8443):
                # TLS banner grab
                context = socket.ssl.create_default_context()
                ssock = context.wrap_socket(sock, server_hostname=host)
                # Try HTTP over TLS
                ssock.send(b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")
                data = ssock.recv(1024)
                ssock.close()
                return data.decode("utf-8", errors="ignore").strip()[:200]

            else:
                # Generic banner grab
                sock.settimeout(2)
                data = sock.recv(1024)
                sock.close()
                return data.decode("utf-8", errors="ignore").strip()[:200]

        except Exception:
            return ""

    @staticmethod
    def get_profile_ports(profile: str) -> List[int]:
        """Get port list for a scan profile."""
        profiles = {
            "quick": [80, 443, 22, 8080],
            "common": COMMON_PORT_LIST,
            "web": WEB_PORT_LIST,
        }
        return profiles.get(profile, COMMON_PORT_LIST)
