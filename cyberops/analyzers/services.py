"""Service identification based on port and banner evidence."""
from typing import Dict, Any, Optional


# Extended service signatures
SERVICE_SIGNATURES = {
    21: {
        "name": "FTP",
        "banners": [b"220", b"FTP"],
    },
    22: {
        "name": "SSH",
        "banners": [b"SSH-"],
    },
    25: {
        "name": "SMTP",
        "banners": [b"220", b"SMTP"],
    },
    80: {
        "name": "HTTP",
        "banners": [b"HTTP/"],
    },
    110: {
        "name": "POP3",
        "banners": [b"+OK"],
    },
    143: {
        "name": "IMAP",
        "banners": [b"* OK"],
    },
    443: {
        "name": "HTTPS",
        "banners": [],
    },
    3306: {
        "name": "MySQL",
        "banners": [b"mysql"],
    },
    5432: {
        "name": "PostgreSQL",
        "banners": [],
    },
    6379: {
        "name": "Redis",
        "banners": [b"-ERR", b"+PONG"],
    },
    8080: {
        "name": "HTTP-alt",
        "banners": [b"HTTP/"],
    },
}


class ServiceAnalyzer:
    """Identify services based on evidence."""

    def analyze(self, port: int, banner: str = "") -> Dict[str, Any]:
        """Analyze a port result and determine service with confidence."""
        result = {
            "port": port,
            "identified_service": "UNKNOWN",
            "confidence": "LOW",
            "method": "port_number_only",
            "evidence": "",
        }

        # Check known port mapping
        if port in SERVICE_SIGNATURES:
            sig = SERVICE_SIGNATURES[port]
            result["identified_service"] = sig["name"]
            result["confidence"] = "MEDIUM"
            result["method"] = "common_port_mapping"
            result["evidence"] = f"Port {port} commonly associated with {sig['name']}"

        # Check banner evidence
        if banner:
            banner_bytes = banner.encode("utf-8", errors="ignore")
            for sig_port, sig in SERVICE_SIGNATURES.items():
                for signature in sig["banners"]:
                    if signature in banner_bytes:
                        result["identified_service"] = sig["name"]
                        result["confidence"] = "HIGH"
                        result["method"] = "banner_match"
                        result["evidence"] = f"Banner contains {signature.decode('utf-8', errors='ignore')} signature"
                        break

        return result
