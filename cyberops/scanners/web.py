"""Web analyzer using standard library HTTP client."""
import ssl
import socket
import json
from urllib.parse import urlparse
from typing import Dict, List, Any, Optional

from cyberops.utils.networking import safe_request, resolve_hostname
from cyberops.utils.validators import validate_url
from cyberops.core.exceptions import NetworkError


class WebScanner:
    """Analyze web targets using standard library only."""

    def __init__(self, timeout: float = 10.0, max_size: int = 5 * 1024 * 1024,
                 user_agent: str = "CyberOps/1.0"):
        self.timeout = timeout
        self.max_size = max_size
        self.user_agent = user_agent

    def scan(self, url: str) -> Dict[str, Any]:
        """Perform comprehensive web scan."""
        url = validate_url(url)
        parsed = urlparse(url)
        hostname = parsed.hostname or ""

        # DNS resolution
        dns_info = self._resolve_dns(hostname)

        # HTTP analysis
        http_result = safe_request(
            url, timeout=self.timeout, max_size=self.max_size,
            headers={"User-Agent": self.user_agent}
        )

        # HTTPS/TLS analysis if applicable
        tls_info = None
        if url.startswith("https://"):
            tls_info = self._analyze_tls(hostname, parsed.port or 443)

        # Parse cookies from headers
        cookies = self._parse_cookies(http_result.get("headers", {}))

        # Check for HTTPS availability on HTTP URLs
        https_available = False
        if url.startswith("http://"):
            https_url = url.replace("http://", "https://", 1)
            https_test = safe_request(https_url, method="HEAD", timeout=5.0,
                                      headers={"User-Agent": self.user_agent})
            https_available = https_test["success"] and https_test["status"] is not None

        return {
            "url": url,
            "hostname": hostname,
            "dns": dns_info,
            "http": http_result,
            "tls": tls_info,
            "cookies": cookies,
            "https_available": https_available,
        }

    def _resolve_dns(self, hostname: str) -> Dict[str, Any]:
        """Resolve DNS for hostname."""
        try:
            ips = resolve_hostname(hostname)
            ipv4 = [ip for ip in ips if "." in ip]
            ipv6 = [ip for ip in ips if ":" in ip]
            return {
                "resolved": True,
                "ipv4": ipv4,
                "ipv6": ipv6,
                "all_ips": ips,
            }
        except Exception as e:
            return {
                "resolved": False,
                "ipv4": [],
                "ipv6": [],
                "all_ips": [],
                "error": str(e),
            }

    def _analyze_tls(self, hostname: str, port: int = 443) -> Dict[str, Any]:
        """Analyze TLS connection."""
        import datetime

        try:
            context = ssl.create_default_context()
            with socket.create_connection((hostname, port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    version = ssock.version()

                    subject = cert.get("subject", ())
                    issuer = cert.get("issuer", ())
                    not_before = cert.get("notBefore")
                    not_after = cert.get("notAfter")
                    serial = cert.get("serialNumber", "")
                    san = cert.get("subjectAltName", ())

                    # Calculate days remaining
                    days_remaining = None
                    if not_after:
                        try:
                            expiry = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                            days_remaining = (expiry - datetime.datetime.utcnow()).days
                        except ValueError:
                            pass

                    return {
                        "success": True,
                        "tls_version": version or "NOT AVAILABLE ON THIS PLATFORM",
                        "cipher": " ".join(str(c) for c in cipher) if cipher else "UNKNOWN",
                        "certificate_subject": str(subject),
                        "certificate_issuer": str(issuer),
                        "not_before": not_before,
                        "not_after": not_after,
                        "days_remaining": days_remaining,
                        "serial_number": serial,
                        "san": [name[1] for name in san if name[0] == "DNS"] if san else [],
                    }
        except Exception as e:
            return {
                "success": False,
                "error": str(e),
            }

    def _parse_cookies(self, headers: Dict[str, str]) -> List[Dict[str, Any]]:
        """Parse Set-Cookie headers."""
        cookies = []
        for key, value in headers.items():
            if key.lower() == "set-cookie":
                parts = value.split(";")
                name_val = parts[0].strip()
                attrs = {}
                for part in parts[1:]:
                    if "=" in part:
                        k, v = part.split("=", 1)
                        attrs[k.strip().lower()] = v.strip()
                    else:
                        attrs[part.strip().lower()] = True

                cookies.append({
                    "raw": value,
                    "name_value": name_val,
                    "secure": attrs.get("secure", False),
                    "httponly": attrs.get("httponly", False),
                    "samesite": attrs.get("samesite", "None"),
                })
        return cookies
