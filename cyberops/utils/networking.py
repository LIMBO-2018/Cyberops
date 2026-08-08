"""Networking utilities using only standard library."""
import socket
import ssl
import urllib.request
import urllib.error
import urllib.parse
from typing import Optional, Dict, List, Tuple, Any
import json


class NetworkError(Exception):
    """Network operation failed."""
    pass


def resolve_hostname(hostname: str, family: int = socket.AF_UNSPEC) -> List[str]:
    """Resolve hostname to IP addresses using getaddrinfo."""
    try:
        results = socket.getaddrinfo(hostname, None, family)
        # Return unique IPs
        seen = set()
        ips = []
        for res in results:
            ip = res[4][0]
            if ip not in seen:
                seen.add(ip)
                ips.append(ip)
        return ips
    except socket.gaierror as e:
        raise NetworkError(f"DNS resolution failed for {hostname}: {e}") from e


def get_local_ips() -> Dict[str, List[str]]:
    """Get local IP addresses without relying on external commands."""
    ips = {"ipv4": [], "ipv6": []}
    try:
        # Method 1: getaddrinfo on hostname
        hostname = socket.gethostname()
        for family in (socket.AF_INET, socket.AF_INET6):
            try:
                results = socket.getaddrinfo(hostname, None, family)
                for res in results:
                    ip = res[4][0]
                    if family == socket.AF_INET:
                        if ip not in ips["ipv4"] and not ip.startswith("127."):
                            ips["ipv4"].append(ip)
                    else:
                        if ip not in ips["ipv6"] and not ip.startswith("::1"):
                            ips["ipv6"].append(ip)
            except socket.gaierror:
                pass
    except Exception:
        pass

    # Method 2: Create a UDP socket to determine primary interface
    if not ips["ipv4"]:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(2)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            if local_ip and not local_ip.startswith("127."):
                ips["ipv4"].append(local_ip)
            s.close()
        except Exception:
            pass

    return ips


def get_gateway() -> Optional[str]:
    """Attempt to determine default gateway."""
    # Try /proc/net/route on Linux/Android
    try:
        with open("/proc/net/route", "r") as f:
            for line in f:
                parts = line.strip().split()
                if len(parts) >= 3 and parts[1] == "00000000":
                    # Convert hex gateway IP to dotted decimal
                    gw_hex = parts[2]
                    if len(gw_hex) == 8:
                        gw = ".".join(str(int(gw_hex[i:i+2], 16)) for i in (6, 4, 2, 0))
                        if gw != "0.0.0.0":
                            return gw
    except (OSError, IOError):
        pass
    return None


def check_tcp_port(host: str, port: int, timeout: float = 2.0) -> Tuple[bool, Optional[float]]:
    """Check if a TCP port is open. Returns (is_open, response_time_ms)."""
    start = __import__("time").time()
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.close()
        elapsed = (__import__("time").time() - start) * 1000
        return True, elapsed
    except (socket.timeout, OSError, ConnectionRefusedError):
        return False, None


def safe_request(
    url: str,
    method: str = "GET",
    timeout: float = 10.0,
    max_size: int = 5 * 1024 * 1024,
    headers: Optional[Dict[str, str]] = None,
    follow_redirects: bool = True,
    max_redirects: int = 10,
) -> Dict[str, Any]:
    """Make an HTTP request using only standard library."""
    import time

    default_headers = {
        "User-Agent": "CyberOps/1.0",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
        "Accept-Encoding": "identity",
        "Connection": "close",
    }
    if headers:
        default_headers.update(headers)

    req = urllib.request.Request(url, method=method, headers=default_headers)

    redirect_chain = []
    start_time = time.time()

    try:
        context = ssl.create_default_context()
        # Allow us to inspect the certificate later if HTTPS
        response = urllib.request.urlopen(req, timeout=timeout, context=context)

        # Handle redirects manually if needed
        if follow_redirects:
            redirects = 0
            while response.geturl() != url and redirects < max_redirects:
                redirect_chain.append({
                    "from": url,
                    "to": response.geturl(),
                    "status": response.getcode(),
                })
                url = response.geturl()
                req = urllib.request.Request(url, method=method, headers=default_headers)
                response = urllib.request.urlopen(req, timeout=timeout, context=context)
                redirects += 1

        final_url = response.geturl()
        status = response.getcode()
        resp_headers = dict(response.headers)
        content_type = resp_headers.get("Content-Type", "")

        # Read content with size limit
        content = b""
        chunk_size = 8192
        while len(content) < max_size:
            chunk = response.read(chunk_size)
            if not chunk:
                break
            content += chunk

        response_time = (time.time() - start_time) * 1000

        return {
            "success": True,
            "url": final_url,
            "original_url": req.full_url,
            "status": status,
            "headers": resp_headers,
            "content": content,
            "content_type": content_type,
            "content_length": len(content),
            "response_time_ms": response_time,
            "redirect_chain": redirect_chain,
            "error": None,
        }

    except urllib.error.HTTPError as e:
        response_time = (time.time() - start_time) * 1000
        return {
            "success": False,
            "url": url,
            "original_url": req.full_url,
            "status": e.code,
            "headers": dict(e.headers) if e.headers else {},
            "content": e.read() if e.fp else b"",
            "content_type": e.headers.get("Content-Type", "") if e.headers else "",
            "content_length": 0,
            "response_time_ms": response_time,
            "redirect_chain": redirect_chain,
            "error": f"HTTP {e.code}: {e.reason}",
        }
    except urllib.error.URLError as e:
        return {
            "success": False,
            "url": url,
            "original_url": req.full_url,
            "status": None,
            "headers": {},
            "content": b"",
            "content_type": "",
            "content_length": 0,
            "response_time_ms": (time.time() - start_time) * 1000,
            "redirect_chain": redirect_chain,
            "error": str(e.reason),
        }
    except Exception as e:
        return {
            "success": False,
            "url": url,
            "original_url": req.full_url,
            "status": None,
            "headers": {},
            "content": b"",
            "content_type": "",
            "content_length": 0,
            "response_time_ms": (time.time() - start_time) * 1000,
            "redirect_chain": redirect_chain,
            "error": str(e),
        }
