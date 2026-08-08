"""TLS/SSL certificate analyzer."""
import socket
import ssl
import datetime
from typing import Dict, Any

from cyberops.core.exceptions import NetworkError


class TLSScanner:
    """Analyze TLS configuration using standard library."""

    def __init__(self, timeout: float = 10.0):
        self.timeout = timeout

    def scan(self, hostname: str, port: int = 443) -> Dict[str, Any]:
        """Scan TLS configuration for a host."""
        hostname = hostname.strip()
        if not hostname:
            raise NetworkError("Empty hostname provided")

        try:
            context = ssl.create_default_context()
            with socket.create_connection((hostname, port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert(binary_form=False)
                    cipher = ssock.cipher()
                    version = ssock.version()

                    # Extract certificate info
                    subject = self._format_name(cert.get("subject", ()))
                    issuer = self._format_name(cert.get("issuer", ()))
                    not_before = cert.get("notBefore", "")
                    not_after = cert.get("notAfter", "")
                    serial = cert.get("serialNumber", "")

                    # Subject Alternative Names
                    san_list = []
                    san = cert.get("subjectAltName", ())
                    if san:
                        for entry in san:
                            if entry[0] == "DNS":
                                san_list.append(entry[1])

                    # Calculate days remaining
                    days_remaining = None
                    expired = False
                    if not_after:
                        try:
                            expiry = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                            days_remaining = (expiry - datetime.datetime.utcnow()).days
                            expired = days_remaining < 0
                        except ValueError:
                            pass

                    # Determine if self-signed
                    self_signed = subject == issuer and subject != ""

                    return {
                        "success": True,
                        "host": hostname,
                        "port": port,
                        "tls_version": version or "NOT AVAILABLE ON THIS PLATFORM",
                        "cipher": " ".join(str(c) for c in cipher) if cipher else "UNKNOWN",
                        "certificate": {
                            "subject": subject,
                            "issuer": issuer,
                            "not_before": not_before,
                            "not_after": not_after,
                            "days_remaining": days_remaining,
                            "expired": expired,
                            "self_signed": self_signed,
                            "serial_number": serial or "NOT AVAILABLE ON THIS PLATFORM",
                            "san": san_list,
                        },
                        "warnings": [],
                    }

        except ssl.SSLError as e:
            return {
                "success": False,
                "host": hostname,
                "port": port,
                "error": f"SSL Error: {e}",
            }
        except socket.timeout:
            return {
                "success": False,
                "host": hostname,
                "port": port,
                "error": "Connection timed out",
            }
        except Exception as e:
            return {
                "success": False,
                "host": hostname,
                "port": port,
                "error": str(e),
            }

    def _format_name(self, name_tuple) -> str:
        """Format certificate name tuple to string."""
        if not name_tuple:
            return ""
        parts = []
        for item in name_tuple:
            if isinstance(item, tuple):
                parts.append(f"{item[0]}={item[1]}")
            elif isinstance(item, list) and len(item) == 2:
                parts.append(f"{item[0]}={item[1]}")
        return ", ".join(parts)
