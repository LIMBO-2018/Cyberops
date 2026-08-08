"""Data access repositories."""
import json
from datetime import datetime
from typing import List, Optional, Dict, Any

from cyberops.core.database import db
from cyberops.core.models import Asset, Scan, Finding, DNSRecord, PortResult, HTTPResult, TLSResult, WebPage, RiskScore


class AssetRepository:
    def create(self, asset: Asset) -> int:
        now = datetime.now().isoformat()
        data = {
            "value": asset.value,
            "type": asset.type,
            "first_seen": now,
            "last_seen": now,
            "tags": asset.tags,
            "notes": asset.notes,
        }
        try:
            return db.insert("assets", data)
        except Exception:
            # Update existing
            db.update("assets", {"last_seen": now, "tags": asset.tags, "notes": asset.notes},
                     "value = ? AND type = ?", (asset.value, asset.type))
            row = db.execute_one("SELECT id FROM assets WHERE value = ? AND type = ?", 
                                (asset.value, asset.type))
            return row["id"] if row else 0

    def get_all(self) -> List[Asset]:
        rows = db.execute("SELECT * FROM assets ORDER BY last_seen DESC")
        return [Asset(**{k: row[k] for k in row.keys()}) for row in rows]

    def get_by_id(self, asset_id: int) -> Optional[Asset]:
        row = db.execute_one("SELECT * FROM assets WHERE id = ?", (asset_id,))
        return Asset(**{k: row[k] for k in row.keys()}) if row else None

    def search(self, query: str) -> List[Asset]:
        pattern = f"%{query}%"
        rows = db.execute(
            "SELECT * FROM assets WHERE value LIKE ? OR tags LIKE ? OR notes LIKE ? ORDER BY last_seen DESC",
            (pattern, pattern, pattern)
        )
        return [Asset(**{k: row[k] for k in row.keys()}) for row in rows]

    def delete(self, asset_id: int) -> bool:
        return db.execute("DELETE FROM assets WHERE id = ?", (asset_id,)) is not None


class ScanRepository:
    def create(self, scan: Scan) -> int:
        data = {
            "target": scan.target,
            "profile": scan.profile,
            "start_time": datetime.now().isoformat(),
            "status": "running",
        }
        return db.insert("scans", data)

    def complete(self, scan_id: int, finding_count: int = 0, risk_score: float = 0.0):
        db.update("scans", {
            "end_time": datetime.now().isoformat(),
            "status": "completed",
            "finding_count": finding_count,
            "risk_score": risk_score,
        }, "id = ?", (scan_id,))

    def fail(self, scan_id: int):
        db.update("scans", {
            "end_time": datetime.now().isoformat(),
            "status": "failed",
        }, "id = ?", (scan_id,))

    def cancel(self, scan_id: int):
        db.update("scans", {
            "end_time": datetime.now().isoformat(),
            "status": "cancelled",
        }, "id = ?", (scan_id,))

    def get_all(self) -> List[Scan]:
        rows = db.execute("SELECT * FROM scans ORDER BY start_time DESC")
        return [Scan(**{k: row[k] for k in row.keys()}) for row in rows]

    def get_by_id(self, scan_id: int) -> Optional[Scan]:
        row = db.execute_one("SELECT * FROM scans WHERE id = ?", (scan_id,))
        return Scan(**{k: row[k] for k in row.keys()}) if row else None

    def delete(self, scan_id: int) -> bool:
        db.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        return True


class FindingRepository:
    def create(self, finding: Finding) -> int:
        data = {
            "scan_id": finding.scan_id,
            "title": finding.title,
            "severity": finding.severity,
            "confidence": finding.confidence,
            "evidence": finding.evidence,
            "recommendation": finding.recommendation,
            "status": finding.status,
            "category": finding.category,
            "target": finding.target,
            "created_at": datetime.now().isoformat(),
        }
        return db.insert("findings", data)

    def get_by_scan(self, scan_id: int) -> List[Finding]:
        rows = db.execute("SELECT * FROM findings WHERE scan_id = ? ORDER BY severity DESC", (scan_id,))
        return [Finding(**{k: row[k] for k in row.keys()}) for row in rows]

    def get_all(self) -> List[Finding]:
        rows = db.execute("SELECT * FROM findings ORDER BY created_at DESC")
        return [Finding(**{k: row[k] for k in row.keys()}) for row in rows]

    def get_by_id(self, finding_id: int) -> Optional[Finding]:
        row = db.execute_one("SELECT * FROM findings WHERE id = ?", (finding_id,))
        return Finding(**{k: row[k] for k in row.keys()}) if row else None

    def update_status(self, finding_id: int, status: str):
        db.update("findings", {"status": status}, "id = ?", (finding_id,))


class DNSRepository:
    def create(self, record: DNSRecord) -> int:
        data = {
            "scan_id": record.scan_id,
            "domain": record.domain,
            "record_type": record.record_type,
            "value": record.value,
            "ttl": record.ttl,
            "raw": record.raw,
        }
        return db.insert("dns_records", data)

    def get_by_scan(self, scan_id: int) -> List[DNSRecord]:
        rows = db.execute("SELECT * FROM dns_records WHERE scan_id = ?", (scan_id,))
        return [DNSRecord(**{k: row[k] for k in row.keys()}) for row in rows]


class PortRepository:
    def create(self, port: PortResult) -> int:
        data = {
            "scan_id": port.scan_id,
            "host": port.host,
            "port": port.port,
            "state": port.state,
            "service": port.service,
            "banner": port.banner,
            "response_time_ms": port.response_time_ms,
        }
        return db.insert("ports", data)

    def get_by_scan(self, scan_id: int) -> List[PortResult]:
        rows = db.execute("SELECT * FROM ports WHERE scan_id = ? ORDER BY port", (scan_id,))
        return [PortResult(**{k: row[k] for k in row.keys()}) for row in rows]


class HTTPRepository:
    def create(self, result: HTTPResult) -> int:
        data = {
            "scan_id": result.scan_id,
            "url": result.url,
            "status": result.status,
            "headers": result.headers,
            "content_type": result.content_type,
            "content_length": result.content_length,
            "response_time_ms": result.response_time_ms,
            "redirect_chain": result.redirect_chain,
            "error": result.error,
        }
        return db.insert("http_results", data)

    def get_by_scan(self, scan_id: int) -> List[HTTPResult]:
        rows = db.execute("SELECT * FROM http_results WHERE scan_id = ?", (scan_id,))
        return [HTTPResult(**{k: row[k] for k in row.keys()}) for row in rows]


class TLSRepository:
    def create(self, result: TLSResult) -> int:
        data = {
            "scan_id": result.scan_id,
            "host": result.host,
            "port": result.port,
            "tls_version": result.tls_version,
            "cipher": result.cipher,
            "certificate_subject": result.certificate_subject,
            "certificate_issuer": result.certificate_issuer,
            "not_before": result.not_before,
            "not_after": result.not_after,
            "days_remaining": result.days_remaining,
            "serial_number": result.serial_number,
            "san": result.san,
            "error": result.error,
        }
        return db.insert("tls_results", data)

    def get_by_scan(self, scan_id: int) -> List[TLSResult]:
        rows = db.execute("SELECT * FROM tls_results WHERE scan_id = ?", (scan_id,))
        return [TLSResult(**{k: row[k] for k in row.keys()}) for row in rows]


class WebPageRepository:
    def create(self, page: WebPage) -> int:
        data = {
            "scan_id": page.scan_id,
            "url": page.url,
            "depth": page.depth,
            "status": page.status,
            "content_type": page.content_type,
            "links": page.links,
            "forms": page.forms,
            "scripts": page.scripts,
            "stylesheets": page.stylesheets,
        }
        return db.insert("web_pages", data)

    def get_by_scan(self, scan_id: int) -> List[WebPage]:
        rows = db.execute("SELECT * FROM web_pages WHERE scan_id = ?", (scan_id,))
        return [WebPage(**{k: row[k] for k in row.keys()}) for row in rows]


# Repository instances
asset_repo = AssetRepository()
scan_repo = ScanRepository()
finding_repo = FindingRepository()
dns_repo = DNSRepository()
port_repo = PortRepository()
http_repo = HTTPRepository()
tls_repo = TLSRepository()
webpage_repo = WebPageRepository()
