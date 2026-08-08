"""TLS certificate and configuration analyzer."""
from typing import Dict, List, Any


class TLSAnalyzer:
    """Analyze TLS results for security findings."""

    def analyze(self, tls_result: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Analyze TLS scan and return findings."""
        findings = []

        if not tls_result.get("success"):
            findings.append({
                "title": "TLS Handshake Failed",
                "severity": "HIGH",
                "confidence": "HIGH",
                "evidence": tls_result.get("error", "Unknown error"),
                "recommendation": "Investigate TLS configuration and certificate validity.",
                "category": "tls",
                "target": f"{tls_result.get('host', '')}:{tls_result.get('port', 443)}",
            })
            return findings

        cert = tls_result.get("certificate", {})

        # Check expiration
        if cert.get("expired"):
            findings.append({
                "title": "Expired TLS Certificate",
                "severity": "HIGH",
                "confidence": "HIGH",
                "evidence": f"Certificate expired on {cert.get('not_after', 'unknown')}",
                "recommendation": "Renew the TLS certificate immediately.",
                "category": "tls",
                "target": tls_result.get("host", ""),
            })
        elif cert.get("days_remaining") is not None and cert["days_remaining"] < 30:
            findings.append({
                "title": "TLS Certificate Expiring Soon",
                "severity": "MEDIUM",
                "confidence": "HIGH",
                "evidence": f"Certificate expires in {cert['days_remaining']} days",
                "recommendation": "Plan certificate renewal before expiration.",
                "category": "tls",
                "target": tls_result.get("host", ""),
            })

        # Check self-signed
        if cert.get("self_signed"):
            findings.append({
                "title": "Self-Signed TLS Certificate",
                "severity": "MEDIUM",
                "confidence": "HIGH",
                "evidence": "Certificate is self-signed.",
                "recommendation": "Use a certificate from a trusted Certificate Authority.",
                "category": "tls",
                "target": tls_result.get("host", ""),
            })

        # Check TLS version
        version = tls_result.get("tls_version", "")
        if version and version.startswith("TLSv1.0") or version.startswith("TLSv1.1") or version.startswith("SSL"):
            findings.append({
                "title": "Weak TLS Version",
                "severity": "HIGH",
                "confidence": "HIGH",
                "evidence": f"TLS version: {version}",
                "recommendation": "Upgrade to TLS 1.2 or higher. Disable TLS 1.0 and 1.1.",
                "category": "tls",
                "target": tls_result.get("host", ""),
            })

        # Check cipher
        cipher = tls_result.get("cipher", "")
        weak_ciphers = ["NULL", "EXPORT", "DES", "RC4", "MD5"]
        if any(wc in cipher.upper() for wc in weak_ciphers):
            findings.append({
                "title": "Weak TLS Cipher",
                "severity": "HIGH",
                "confidence": "MEDIUM",
                "evidence": f"Cipher: {cipher}",
                "recommendation": "Disable weak ciphers and use only strong, modern ciphers.",
                "category": "tls",
                "target": tls_result.get("host", ""),
            })

        return findings
