"""Scan orchestration engine."""
import signal
import time
from datetime import datetime
from typing import Dict, List, Any, Optional, Callable

from cyberops.scanners.dns import DNSScanner
from cyberops.scanners.web import WebScanner
from cyberops.scanners.tls import TLSScanner
from cyberops.scanners.ports import PortScanner, COMMON_SERVICES
from cyberops.scanners.network import NetworkScanner
from cyberops.scanners.crawler import WebCrawler
from cyberops.analyzers.headers import HeaderAnalyzer
from cyberops.analyzers.tls import TLSAnalyzer
from cyberops.analyzers.technologies import TechnologyAnalyzer
from cyberops.analyzers.risk import RiskEngine
from cyberops.analyzers.services import ServiceAnalyzer
from cyberops.core.models import Scan, Finding, DNSRecord, PortResult, HTTPResult, TLSResult, WebPage, Asset
from cyberops.core.config import CONFIG
from cyberops.core.exceptions import ScanError
from cyberops.storage.repositories import (
    scan_repo, finding_repo, dns_repo, port_repo, http_repo, 
    tls_repo, webpage_repo, asset_repo
)
from cyberops.utils.platform import PLATFORM


class ScanEngine:
    """Orchestrates cybersecurity scans."""

    PROFILES = {
        "quick": ["dns", "http"],
        "standard": ["dns", "http", "tls", "headers", "tech"],
        "web": ["dns", "http", "tls", "headers", "tech", "crawl"],
        "network": ["dns", "ports"],
        "full": ["dns", "http", "tls", "headers", "tech", "crawl", "ports"],
    }

    def __init__(self):
        self.cancelled = False
        self._setup_signal_handler()

    def _setup_signal_handler(self):
        """Setup graceful cancellation."""
        def handler(signum, frame):
            self.cancelled = True
        try:
            signal.signal(signal.SIGINT, handler)
        except (ValueError, OSError):
            pass  # May fail in some environments

    def scan(self, target: str, profile: str = "standard", 
             progress_callback: Optional[Callable] = None,
             options: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Run a scan with the specified profile."""
        options = options or {}

        if profile not in self.PROFILES:
            raise ScanError(f"Unknown profile: {profile}. Available: {', '.join(self.PROFILES.keys())}")

        # Create scan record
        scan_record = Scan(target=target, profile=profile)
        scan_id = scan_repo.create(scan_record)

        start_time = time.time()
        all_findings: List[Dict[str, Any]] = []

        try:
            modules = self.PROFILES[profile]

            # Register asset
            asset_type = "domain" if "." in target and not target.replace(".", "").isdigit() else "ip"
            if target.startswith(("http://", "https://")):
                asset_type = "url"
            asset_repo.create(Asset(value=target, type=asset_type))

            for module in modules:
                if self.cancelled:
                    break

                if progress_callback:
                    progress_callback(f"Running {module}...")

                if module == "dns":
                    findings = self._run_dns(scan_id, target, options)
                    all_findings.extend(findings)

                elif module == "http":
                    findings = self._run_http(scan_id, target, options)
                    all_findings.extend(findings)

                elif module == "tls":
                    findings = self._run_tls(scan_id, target, options)
                    all_findings.extend(findings)

                elif module == "headers":
                    findings = self._run_headers(scan_id, target, options)
                    all_findings.extend(findings)

                elif module == "tech":
                    findings = self._run_tech(scan_id, target, options)
                    all_findings.extend(findings)

                elif module == "crawl":
                    self._run_crawl(scan_id, target, options, progress_callback)

                elif module == "ports":
                    self._run_ports(scan_id, target, options, progress_callback)

            # Calculate risk score
            risk = RiskEngine().calculate(all_findings)

            # Save findings
            for finding_data in all_findings:
                finding = Finding(
                    scan_id=scan_id,
                    title=finding_data["title"],
                    severity=finding_data["severity"],
                    confidence=finding_data["confidence"],
                    evidence=finding_data["evidence"],
                    recommendation=finding_data.get("recommendation", ""),
                    category=finding_data.get("category", ""),
                    target=finding_data.get("target", target),
                )
                finding_repo.create(finding)

            if self.cancelled:
                scan_repo.cancel(scan_id)
                status = "cancelled"
            else:
                scan_repo.complete(scan_id, finding_count=len(all_findings), risk_score=risk["score"])
                status = "completed"

            duration = int((time.time() - start_time) * 1000)

            return {
                "scan_id": scan_id,
                "target": target,
                "profile": profile,
                "status": status,
                "duration_ms": duration,
                "findings_count": len(all_findings),
                "risk_score": risk,
                "findings": all_findings,
            }

        except Exception as e:
            scan_repo.fail(scan_id)
            raise ScanError(f"Scan failed: {e}") from e

    def _run_dns(self, scan_id: int, target: str, options: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Run DNS scan module."""
        findings = []
        scanner = DNSScanner()

        # Determine domain from target
        domain = target
        if target.startswith(("http://", "https://")):
            from urllib.parse import urlparse
            domain = urlparse(target).hostname or target

        try:
            result = scanner.scan(domain)

            # Store DNS records
            for record in result.get("records", []):
                for value in record.get("values", []):
                    dns_repo.create(DNSRecord(
                        scan_id=scan_id,
                        domain=record["domain"],
                        record_type=record["type"],
                        value=value,
                        ttl=record.get("ttl"),
                        raw=record.get("raw", ""),
                    ))

            # Add findings from DNS analysis
            analysis = result.get("analysis", {})
            if analysis.get("warnings"):
                for warning in analysis["warnings"]:
                    findings.append({
                        "title": "DNS Security Observation",
                        "severity": "INFO",
                        "confidence": "HIGH",
                        "evidence": warning,
                        "recommendation": "Review DNS security configuration.",
                        "category": "dns",
                        "target": domain,
                    })

            if analysis.get("dmarc"):
                dmarc = analysis["dmarc"]
                findings.append({
                    "title": f"DMARC Policy: {dmarc['policy']}",
                    "severity": "INFO" if dmarc["policy"] == "reject" else "LOW",
                    "confidence": "HIGH",
                    "evidence": dmarc["raw"],
                    "recommendation": dmarc["note"],
                    "category": "dns",
                    "target": domain,
                })

        except Exception as e:
            findings.append({
                "title": "DNS Scan Error",
                "severity": "INFO",
                "confidence": "HIGH",
                "evidence": str(e),
                "category": "dns",
                "target": domain,
            })

        return findings

    def _run_http(self, scan_id: int, target: str, options: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Run HTTP scan module."""
        findings = []
        scanner = WebScanner(timeout=options.get("timeout", CONFIG.get("timeout")))

        url = target if target.startswith(("http://", "https://")) else f"https://{target}"

        try:
            result = scanner.scan(url)
            http_data = result.get("http", {})

            # Store HTTP result
            if http_data.get("status"):
                http_repo.create(HTTPResult(
                    scan_id=scan_id,
                    url=http_data.get("url", url),
                    status=http_data.get("status"),
                    headers=__import__("json").dumps(http_data.get("headers", {})),
                    content_type=http_data.get("content_type", ""),
                    content_length=http_data.get("content_length", 0),
                    response_time_ms=http_data.get("response_time_ms"),
                    redirect_chain=__import__("json").dumps(http_data.get("redirect_chain", [])),
                    error=http_data.get("error", ""),
                ))

            # Check for HTTP -> HTTPS redirect issues
            if url.startswith("http://") and result.get("https_available"):
                findings.append({
                    "title": "HTTP Available - HTTPS Upgrade Possible",
                    "severity": "LOW",
                    "confidence": "HIGH",
                    "evidence": f"URL {url} responds over HTTP. HTTPS is also available.",
                    "recommendation": "Redirect all HTTP traffic to HTTPS.",
                    "category": "web",
                    "target": url,
                })

            # Check for redirect chain issues
            redirects = http_data.get("redirect_chain", [])
            if len(redirects) > 5:
                findings.append({
                    "title": "Long Redirect Chain",
                    "severity": "LOW",
                    "confidence": "HIGH",
                    "evidence": f"{len(redirects)} redirects detected.",
                    "recommendation": "Minimize redirect chains for better performance and security.",
                    "category": "web",
                    "target": url,
                })

        except Exception as e:
            findings.append({
                "title": "HTTP Scan Error",
                "severity": "INFO",
                "confidence": "HIGH",
                "evidence": str(e),
                "category": "web",
                "target": url,
            })

        return findings

    def _run_tls(self, scan_id: int, target: str, options: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Run TLS scan module."""
        scanner = TLSScanner(timeout=options.get("timeout", CONFIG.get("timeout")))

        hostname = target
        if target.startswith(("http://", "https://")):
            from urllib.parse import urlparse
            hostname = urlparse(target).hostname or target

        try:
            result = scanner.scan(hostname)

            # Store TLS result
            if result.get("success"):
                cert = result.get("certificate", {})
                tls_repo.create(TLSResult(
                    scan_id=scan_id,
                    host=result.get("host", hostname),
                    port=result.get("port", 443),
                    tls_version=result.get("tls_version", ""),
                    cipher=result.get("cipher", ""),
                    certificate_subject=cert.get("subject", ""),
                    certificate_issuer=cert.get("issuer", ""),
                    not_before=cert.get("not_before", ""),
                    not_after=cert.get("not_after", ""),
                    days_remaining=cert.get("days_remaining"),
                    serial_number=cert.get("serial_number", ""),
                    san=", ".join(cert.get("san", [])),
                    error=result.get("error", ""),
                ))

            # Analyze for findings
            analyzer = TLSAnalyzer()
            return analyzer.analyze(result)

        except Exception as e:
            return [{
                "title": "TLS Scan Error",
                "severity": "INFO",
                "confidence": "HIGH",
                "evidence": str(e),
                "category": "tls",
                "target": hostname,
            }]

    def _run_headers(self, scan_id: int, target: str, options: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Run security headers analysis."""
        from cyberops.utils.networking import safe_request

        url = target if target.startswith(("http://", "https://")) else f"https://{target}"

        try:
            result = safe_request(url, timeout=options.get("timeout", CONFIG.get("timeout")))
            if result.get("success"):
                analyzer = HeaderAnalyzer()
                return analyzer.analyze(result.get("headers", {}), url)
        except Exception:
            pass

        return []

    def _run_tech(self, scan_id: int, target: str, options: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Run technology detection."""
        from cyberops.utils.networking import safe_request

        url = target if target.startswith(("http://", "https://")) else f"https://{target}"

        try:
            result = safe_request(url, timeout=options.get("timeout", CONFIG.get("timeout")))
            if result.get("success"):
                html_content = result.get("content", b"").decode("utf-8", errors="ignore")
                analyzer = TechnologyAnalyzer()
                techs = analyzer.analyze(result.get("headers", {}), html_content)

                findings = []
                for tech in techs:
                    findings.append({
                        "title": f"Technology Detected: {tech['name']}",
                        "severity": "INFO",
                        "confidence": tech["confidence"],
                        "evidence": tech["evidence"],
                        "recommendation": "Review technology stack for known vulnerabilities.",
                        "category": "technology",
                        "target": url,
                    })
                return findings
        except Exception:
            pass

        return []

    def _run_crawl(self, scan_id: int, target: str, options: Dict[str, Any],
                   progress_callback: Optional[Callable] = None):
        """Run web crawler."""
        url = target if target.startswith(("http://", "https://")) else f"https://{target}"

        try:
            crawler = WebCrawler()
            result = crawler.crawl(
                url,
                max_depth=options.get("depth", CONFIG.get("default_depth")),
                max_pages=options.get("max_pages", CONFIG.get("default_max_pages")),
            )

            for page in result.get("pages", []):
                webpage_repo.create(WebPage(
                    scan_id=scan_id,
                    url=page["url"],
                    depth=page["depth"],
                    status=page.get("status"),
                    content_type=page.get("content_type", ""),
                    links=__import__("json").dumps(page.get("links", [])),
                    forms=__import__("json").dumps(page.get("forms", [])),
                    scripts=__import__("json").dumps(page.get("scripts", [])),
                    stylesheets=__import__("json").dumps(page.get("stylesheets", [])),
                ))
        except Exception:
            pass

    def _run_ports(self, scan_id: int, target: str, options: Dict[str, Any],
                   progress_callback: Optional[Callable] = None) -> List[Dict[str, Any]]:
        """Run port scan."""
        from cyberops.utils.validators import validate_ip

        host = target
        if target.startswith(("http://", "https://")):
            from urllib.parse import urlparse
            host = urlparse(target).hostname or target

        try:
            # Validate as IP, or resolve
            try:
                validate_ip(host)
            except Exception:
                import socket
                host = socket.gethostbyname(host)
        except Exception:
            return [{
                "title": "Port Scan Error",
                "severity": "INFO",
                "confidence": "HIGH",
                "evidence": f"Could not resolve {target} for port scanning.",
                "category": "network",
                "target": target,
            }]

        scanner = PortScanner(
            timeout=options.get("port_timeout", CONFIG.get("default_port_timeout")),
            concurrency=options.get("concurrency", CONFIG.get("default_concurrency")),
        )

        profile = options.get("port_profile", "common")
        ports = PortScanner.get_profile_ports(profile)

        if options.get("ports"):
            ports = options["ports"]

        try:
            result = scanner.scan(host, ports)

            for port_data in result.get("results", []):
                port_repo.create(PortResult(
                    scan_id=scan_id,
                    host=port_data["host"],
                    port=port_data["port"],
                    state=port_data["state"],
                    service=port_data["service"],
                    banner=port_data.get("banner", ""),
                    response_time_ms=port_data.get("response_time_ms"),
                ))

            findings = []
            open_ports = [p for p in result.get("results", []) if p["state"] == "open"]
            for port_data in open_ports:
                svc_analyzer = ServiceAnalyzer()
                svc_info = svc_analyzer.analyze(port_data["port"], port_data.get("banner", ""))

                findings.append({
                    "title": f"Open Port: {port_data['port']}/{svc_info['identified_service']}",
                    "severity": "INFO",
                    "confidence": svc_info["confidence"],
                    "evidence": f"Port {port_data['port']} is open. Service: {svc_info['identified_service']} (confidence: {svc_info['confidence']})",
                    "recommendation": "Verify this port should be exposed.",
                    "category": "network",
                    "target": f"{host}:{port_data['port']}",
                })

            return findings

        except Exception as e:
            return [{
                "title": "Port Scan Error",
                "severity": "INFO",
                "confidence": "HIGH",
                "evidence": str(e),
                "category": "network",
                "target": host,
            }]
