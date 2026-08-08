"""CyberOps Risk Score engine."""
from typing import Dict, List, Any

from cyberops.core.config import CONFIG


class RiskEngine:
    """Deterministic risk scoring. Not CVSS."""

    SEVERITY_WEIGHTS = {
        "INFO": 1,
        "LOW": 2,
        "MEDIUM": 5,
        "HIGH": 8,
        "CRITICAL": 10,
    }

    CONFIDENCE_MULTIPLIERS = {
        "HIGH": 1.0,
        "MEDIUM": 0.75,
        "LOW": 0.5,
    }

    def calculate(self, findings: List[Dict[str, Any]], 
                  exposure_factor: float = 1.0) -> Dict[str, Any]:
        """Calculate CYBEROPS RISK SCORE."""
        if not findings:
            return {
                "score": 0.0,
                "max_possible": 100.0,
                "severity_counts": {},
                "factors": {},
                "rating": "NONE",
            }

        severity_counts = {"INFO": 0, "LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
        weighted_sum = 0.0

        for finding in findings:
            sev = finding.get("severity", "INFO").upper()
            conf = finding.get("confidence", "HIGH").upper()

            severity_counts[sev] = severity_counts.get(sev, 0) + 1

            base_weight = self.SEVERITY_WEIGHTS.get(sev, 1)
            conf_mult = self.CONFIDENCE_MULTIPLIERS.get(conf, 0.5)
            weighted_sum += base_weight * conf_mult

        # Calculate components
        severity_component = min(weighted_sum * 2, 60)  # Max 60 from severity
        count_component = min(len(findings) * 1.5, 20)   # Max 20 from count
        exposure_component = min(exposure_factor * 20, 20)  # Max 20 from exposure

        score = severity_component + count_component + exposure_component
        score = min(score, 100.0)

        # Determine rating
        if score == 0:
            rating = "NONE"
        elif score < 20:
            rating = "LOW"
        elif score < 40:
            rating = "MEDIUM"
        elif score < 70:
            rating = "HIGH"
        else:
            rating = "CRITICAL"

        return {
            "score": round(score, 2),
            "max_possible": 100.0,
            "severity_counts": severity_counts,
            "factors": {
                "severity_component": round(severity_component, 2),
                "count_component": round(count_component, 2),
                "exposure_component": round(exposure_component, 2),
            },
            "rating": rating,
        }
