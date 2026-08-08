"""DNS scanner with dual backend: standard library + Termux fallback."""
import socket
import re
from typing import List, Dict, Any, Optional
from dataclasses import dataclass

from cyberops.utils.platform import PLATFORM
from cyberops.utils.subprocess import run_dns_lookup
from cyberops.core.exceptions import NetworkError


@dataclass
class DNSResult:
    domain: str
    record_type: str
    values: List[str]
    ttl: Optional[int] = None
    raw: str = ""
    security_note: str = ""


class DNSScanner:
    """DNS scanner with Python standard library and optional dnspython/Termux fallback."""

    RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "PTR"]

    def __init__(self):
        self.has_dnspython = PLATFORM.has_module("dns")
        self.has_nslookup = PLATFORM.has_binary("nslookup")
        self.has_dig = PLATFORM.has_binary("dig")
        self.backend = self._detect_backend()

    def _detect_backend(self) -> str:
        """Detect best available DNS backend."""
        if self.has_dnspython:
            return "dnspython"
        if self.has_dig or self.has_nslookup:
            return "termux"
        return "stdlib"

    def scan(self, domain: str, record_types: Optional[List[str]] = None) -> Dict[str, Any]:
        """Scan DNS records for a domain."""
        domain = domain.strip().lower()
        if not domain:
            raise NetworkError("Empty domain provided")

        types = record_types or ["A", "AAAA", "MX", "NS", "TXT"]
        results = []
        backend_used = self.backend

        for rtype in types:
            rtype = rtype.upper()
            try:
                if self.backend == "dnspython":
                    records = self._query_dnspython(domain, rtype)
                elif self.backend == "termux":
                    records = self._query_termux(domain, rtype)
                else:
                    records = self._query_stdlib(domain, rtype)
                results.extend(records)
            except Exception as e:
                results.append(DNSResult(
                    domain=domain, record_type=rtype, values=[],
                    raw=f"", security_note=f"Query failed: {e}"
                ))

        # Analyze security-relevant records
        analysis = self._analyze_records(domain, results)

        return {
            "domain": domain,
            "backend": backend_used,
            "records": [self._result_to_dict(r) for r in results],
            "analysis": analysis,
        }

    def _query_stdlib(self, domain: str, rtype: str) -> List[DNSResult]:
        """Query using Python standard library (limited types)."""
        results = []

        if rtype in ("A", "AAAA"):
            family = socket.AF_INET if rtype == "A" else socket.AF_INET6
            try:
                infos = socket.getaddrinfo(domain, None, family)
                ips = list(dict.fromkeys([info[4][0] for info in infos]))
                if ips:
                    results.append(DNSResult(
                        domain=domain, record_type=rtype, values=ips,
                        raw=f"Standard library getaddrinfo({rtype})"
                    ))
            except socket.gaierror:
                pass

        elif rtype == "MX":
            # Standard library cannot do MX directly
            pass

        elif rtype in ("NS", "CNAME", "TXT", "SOA", "PTR"):
            # Standard library has no direct support for these
            pass

        return results

    def _query_dnspython(self, domain: str, rtype: str) -> List[DNSResult]:
        """Query using dnspython if available."""
        import dns.resolver
        import dns.exception

        results = []
        try:
            answer = dns.resolver.resolve(domain, rtype)
            values = [str(rdata) for rdata in answer]
            ttl = answer.rrset.ttl if hasattr(answer, "rrset") else None
            results.append(DNSResult(
                domain=domain, record_type=rtype, values=values,
                ttl=ttl, raw=f"dnspython {rtype} query"
            ))
        except dns.exception.DNSException:
            pass
        return results

    def _query_termux(self, domain: str, rtype: str) -> List[DNSResult]:
        """Query using Termux DNS utilities."""
        results = []
        response = run_dns_lookup(domain, rtype)

        if not response["success"]:
            return results

        stdout = response["stdout"]
        values = []

        if self.has_dig:
            # dig +short output: one record per line
            for line in stdout.strip().split("\n"):
                line = line.strip()
                if line and not line.startswith(";"):
                    values.append(line)
        elif self.has_nslookup:
            # Parse nslookup output
            in_answer = False
            for line in stdout.split("\n"):
                if "answer:" in line.lower() or "non-authoritative answer:" in line.lower():
                    in_answer = True
                    continue
                if in_answer and "=" in line:
                    parts = line.split("=", 1)
                    if len(parts) == 2:
                        val = parts[1].strip()
                        if val:
                            values.append(val)
                elif in_answer and line.strip() and not line.startswith("*"):
                    # Try to extract IP or hostname
                    parts = line.split()
                    if len(parts) >= 2:
                        values.append(parts[-1])

        if values:
            results.append(DNSResult(
                domain=domain, record_type=rtype, values=values,
                raw=stdout[:500]
            ))

        return results

    def _analyze_records(self, domain: str, results: List[DNSResult]) -> Dict[str, Any]:
        """Analyze DNS records for security observations."""
        analysis = {
            "spf": None,
            "dmarc": None,
            "has_mx": False,
            "has_a": False,
            "has_aaaa": False,
            "warnings": [],
        }

        for result in results:
            if result.record_type == "TXT":
                for value in result.values:
                    if "v=spf1" in value:
                        analysis["spf"] = {
                            "present": True,
                            "policy": value,
                            "note": "SPF record found. This helps prevent email spoofing but does not guarantee security.",
                        }
                    if "v=DMARC1" in value:
                        policy = "none"
                        if "p=quarantine" in value:
                            policy = "quarantine"
                        elif "p=reject" in value:
                            policy = "reject"
                        analysis["dmarc"] = {
                            "present": True,
                            "policy": policy,
                            "raw": value,
                            "note": f"DMARC policy is '{policy}'. 'none' is monitoring-only; 'quarantine' or 'reject' provide stronger protection.",
                        }
            elif result.record_type == "MX" and result.values:
                analysis["has_mx"] = True
            elif result.record_type == "A" and result.values:
                analysis["has_a"] = True
            elif result.record_type == "AAAA" and result.values:
                analysis["has_aaaa"] = True

        if not analysis["spf"]:
            analysis["warnings"].append("No SPF record found. Email spoofing protection is not configured.")
        if not analysis["dmarc"]:
            analysis["warnings"].append("No DMARC record found. Email authentication policy is not defined.")

        return analysis

    def _result_to_dict(self, result: DNSResult) -> Dict[str, Any]:
        return {
            "domain": result.domain,
            "type": result.record_type,
            "values": result.values,
            "ttl": result.ttl,
            "raw": result.raw,
            "security_note": result.security_note,
        }
