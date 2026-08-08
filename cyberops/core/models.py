"""Data models using dataclasses (standard library)."""
from dataclasses import dataclass, field, asdict
from datetime import datetime
from typing import Optional, List, Dict, Any
import json


@dataclass
class Asset:
    id: Optional[int] = None
    value: str = ""
    type: str = ""  # domain, hostname, ip, url, network, service
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    tags: str = ""
    notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Scan:
    id: Optional[int] = None
    target: str = ""
    profile: str = "standard"
    start_time: Optional[str] = None
    end_time: Optional[str] = None
    duration_ms: Optional[int] = None
    status: str = "pending"  # pending, running, completed, cancelled, failed
    finding_count: int = 0
    risk_score: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    id: Optional[int] = None
    scan_id: Optional[int] = None
    title: str = ""
    severity: str = "INFO"  # INFO, LOW, MEDIUM, HIGH, CRITICAL
    confidence: str = "HIGH"  # HIGH, MEDIUM, LOW
    evidence: str = ""
    recommendation: str = ""
    status: str = "OPEN"  # OPEN, CONFIRMED, ACCEPTED_RISK, RESOLVED, FALSE_POSITIVE
    category: str = ""
    target: str = ""
    created_at: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class DNSRecord:
    id: Optional[int] = None
    scan_id: Optional[int] = None
    domain: str = ""
    record_type: str = ""
    value: str = ""
    ttl: Optional[int] = None
    raw: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class PortResult:
    id: Optional[int] = None
    scan_id: Optional[int] = None
    host: str = ""
    port: int = 0
    state: str = ""  # open, closed, filtered
    service: str = ""
    banner: str = ""
    response_time_ms: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class HTTPResult:
    id: Optional[int] = None
    scan_id: Optional[int] = None
    url: str = ""
    status: Optional[int] = None
    headers: str = ""  # JSON string
    content_type: str = ""
    content_length: int = 0
    response_time_ms: Optional[float] = None
    redirect_chain: str = ""  # JSON string
    error: str = ""

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        try:
            data["headers"] = json.loads(self.headers) if self.headers else {}
        except json.JSONDecodeError:
            data["headers"] = {}
        try:
            data["redirect_chain"] = json.loads(self.redirect_chain) if self.redirect_chain else []
        except json.JSONDecodeError:
            data["redirect_chain"] = []
        return data


@dataclass
class TLSResult:
    id: Optional[int] = None
    scan_id: Optional[int] = None
    host: str = ""
    port: int = 443
    tls_version: str = ""
    cipher: str = ""
    certificate_subject: str = ""
    certificate_issuer: str = ""
    not_before: Optional[str] = None
    not_after: Optional[str] = None
    days_remaining: Optional[int] = None
    serial_number: str = ""
    san: str = ""
    error: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class WebPage:
    id: Optional[int] = None
    scan_id: Optional[int] = None
    url: str = ""
    depth: int = 0
    status: Optional[int] = None
    content_type: str = ""
    links: str = ""  # JSON
    forms: str = ""  # JSON
    scripts: str = ""  # JSON
    stylesheets: str = ""  # JSON

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        for field in ["links", "forms", "scripts", "stylesheets"]:
            try:
                data[field] = json.loads(getattr(self, field)) if getattr(self, field) else []
            except json.JSONDecodeError:
                data[field] = []
        return data


@dataclass
class RiskScore:
    scan_id: int = 0
    score: float = 0.0
    severity_counts: Dict[str, int] = field(default_factory=dict)
    factors: Dict[str, float] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
