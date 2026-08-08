"""Security headers analyzer."""
from typing import Dict, List, Any


class HeaderAnalyzer:
    """Analyze HTTP security headers."""

    SECURITY_HEADERS = {
        "strict-transport-security": {
            "name": "Strict-Transport-Security",
            "severity_if_missing": "MEDIUM",
            "description": "Enforces HTTPS connections and prevents downgrade attacks.",
        },
        "content-security-policy": {
            "name": "Content-Security-Policy",
            "severity_if_missing": "MEDIUM",
            "description": "Controls resources the browser is allowed to load.",
        },
        "x-content-type-options": {
            "name": "X-Content-Type-Options",
            "severity_if_missing": "LOW",
            "description": "Prevents MIME type sniffing attacks.",
        },
        "x-frame-options": {
            "name": "X-Frame-Options",
            "severity_if_missing": "MEDIUM",
            "description": "Protects against clickjacking attacks.",
        },
        "referrer-policy": {
            "name": "Referrer-Policy",
            "severity_if_missing": "LOW",
            "description": "Controls how much referrer information is shared.",
        },
        "permissions-policy": {
            "name": "Permissions-Policy",
            "severity_if_missing": "LOW",
            "description": "Controls browser features and APIs.",
        },
    }

    def analyze(self, headers: Dict[str, str], url: str) -> List[Dict[str, Any]]:
        """Analyze security headers and return findings."""
        findings = []
        headers_lower = {k.lower(): v for k, v in headers.items()}

        for key, info in self.SECURITY_HEADERS.items():
            if key not in headers_lower:
                findings.append({
                    "title": f"Missing {info['name']}",
                    "severity": info["severity_if_missing"],
                    "confidence": "HIGH",
                    "evidence": f"Header '{info['name']}' not present in response.",
                    "recommendation": info["description"],
                    "category": "security_headers",
                    "target": url,
                })
            else:
                value = headers_lower[key]
                # Analyze specific header values
                extra = self._analyze_header_value(key, value)
                if extra:
                    findings.append(extra)

        # Check for information disclosure headers
        info_headers = ["server", "x-powered-by", "x-aspnet-version", "x-generator"]
        for h in info_headers:
            if h in headers_lower:
                findings.append({
                    "title": f"Information Disclosure: {h.title()}",
                    "severity": "INFO",
                    "confidence": "HIGH",
                    "evidence": f"{h.title()}: {headers_lower[h]}",
                    "recommendation": "Consider removing or obfuscating this header to reduce information leakage.",
                    "category": "information_disclosure",
                    "target": url,
                })

        return findings

    def _analyze_header_value(self, header: str, value: str) -> Dict[str, Any]:
        """Analyze specific header values for misconfigurations."""
        if header == "x-frame-options":
            val = value.upper()
            if val not in ("DENY", "SAMEORIGIN"):
                return {
                    "title": "Weak X-Frame-Options Configuration",
                    "severity": "MEDIUM",
                    "confidence": "HIGH",
                    "evidence": f"X-Frame-Options: {value}",
                    "recommendation": "Use 'DENY' or 'SAMEORIGIN' to prevent clickjacking.",
                    "category": "security_headers",
                    "target": "",
                }

        elif header == "strict-transport-security":
            if "max-age" not in value.lower():
                return {
                    "title": "HSTS Missing max-age",
                    "severity": "MEDIUM",
                    "confidence": "HIGH",
                    "evidence": f"HSTS: {value}",
                    "recommendation": "Include 'max-age' directive (recommended: 31536000 seconds).",
                    "category": "security_headers",
                    "target": "",
                }

        return {}
