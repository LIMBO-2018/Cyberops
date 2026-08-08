"""Lightweight technology detection from HTTP evidence."""
import re
from typing import Dict, List, Any


class TechnologyAnalyzer:
    """Detect technologies from HTTP headers and content evidence."""

    # Technology signatures: (name, header_patterns, body_patterns)
    SIGNATURES = [
        ("Nginx", {"server": r"nginx"}, []),
        ("Apache", {"server": r"Apache"}, []),
        ("Cloudflare", {"server": r"cloudflare", "cf-ray": r""}, []),
        ("AWS ALB", {"server": r"awselb"}, []),
        ("Express.js", {"x-powered-by": r"Express"}, []),
        ("PHP", {"x-powered-by": r"PHP", "server": r"PHP"}, [r"<\?php"]),
        ("WordPress", {}, [r"/wp-content/", r"/wp-includes/", r"wordpress"]),
        ("Drupal", {}, [r"/sites/default/", r"drupal"]),
        ("Joomla", {}, [r"/media/jui/", r"joomla"]),
        ("React", {}, [r"reactroot", r"data-reactroot", r"__REACT_INSPECTOR__"]),
        ("Vue.js", {}, [r"vue\.js", r"__VUE__"]),
        ("Angular", {}, [r"ng-app", r"angular\.js"]),
        ("jQuery", {}, [r"jquery"]),
        ("Bootstrap", {}, [r"bootstrap"]),
        ("Google Analytics", {}, [r"google-analytics", r"gtag", r"googletagmanager"]),
        ("GitHub Pages", {}, [r"github\.io"]),
        ("Vercel", {"server": r"Vercel"}, []),
        ("Netlify", {"server": r"Netlify"}, []),
        ("Fastly", {"via": r"fastly"}, []),
        ("Akamai", {"server": r"Akamai"}, []),
        ("IIS", {"server": r"Microsoft-IIS"}, []),
        ("ASP.NET", {"x-aspnet-version": r"", "x-powered-by": r"ASP\.NET"}, []),
        ("Django", {}, [r"csrfmiddlewaretoken", r"django"]),
        ("Rails", {}, [r"csrf-param", r"rails"]),
        ("Laravel", {}, [r"laravel_session"]),
    ]

    def analyze(self, headers: Dict[str, str], html_content: str = "") -> List[Dict[str, Any]]:
        """Detect technologies from HTTP response."""
        detected = []
        headers_lower = {k.lower(): v for k, v in headers.items()}
        html_lower = html_content.lower()

        for name, header_patterns, body_patterns in self.SIGNATURES:
            confidence = "LOW"
            evidence = []

            # Check header patterns
            for header_name, pattern in header_patterns.items():
                if header_name in headers_lower:
                    value = headers_lower[header_name]
                    if not pattern or re.search(pattern, value, re.IGNORECASE):
                        confidence = "HIGH"
                        evidence.append(f"Header '{header_name}': {value}")

            # Check body patterns
            for pattern in body_patterns:
                if re.search(pattern, html_lower):
                    if confidence == "LOW":
                        confidence = "MEDIUM"
                    evidence.append(f"Body contains pattern: {pattern}")

            if evidence:
                detected.append({
                    "name": name,
                    "confidence": confidence,
                    "evidence": "; ".join(evidence),
                    "category": "web_technology",
                })

        return detected
