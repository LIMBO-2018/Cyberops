"""SQLite database manager using standard library only."""
import sqlite3
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from contextlib import contextmanager

from cyberops.utils.platform import PLATFORM
from cyberops.core.config import CONFIG
from cyberops.core.exceptions import DatabaseError


class Database:
    """CyberOps SQLite database manager."""

    def __init__(self, db_path: Optional[str] = None):
        self.db_path = Path(db_path or CONFIG.get("database_path"))
        PLATFORM.ensure_dirs()
        self._init_database()

    @contextmanager
    def connection(self):
        """Get a database connection with foreign keys enabled."""
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_database(self):
        """Initialize database with schema."""
        with self.connection() as conn:
            self._create_tables(conn)
            self._ensure_columns(conn)
            self._ensure_schema_version(conn)

    def _create_tables(self, conn: sqlite3.Connection):
        """Create all required tables."""
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT
            );

            CREATE TABLE IF NOT EXISTS assets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                value TEXT NOT NULL,
                type TEXT NOT NULL,
                first_seen TEXT,
                last_seen TEXT,
                tags TEXT,
                notes TEXT,
                UNIQUE(value, type)
            );

            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                profile TEXT DEFAULT 'standard',
                start_time TEXT,
                end_time TEXT,
                duration_ms INTEGER,
                status TEXT DEFAULT 'pending',
                finding_count INTEGER DEFAULT 0,
                risk_score REAL DEFAULT 0.0
            );

            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER,
                title TEXT NOT NULL,
                severity TEXT DEFAULT 'INFO',
                confidence TEXT DEFAULT 'HIGH',
                evidence TEXT,
                recommendation TEXT,
                status TEXT DEFAULT 'OPEN',
                category TEXT,
                target TEXT,
                created_at TEXT,
                FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS dns_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER,
                domain TEXT NOT NULL,
                record_type TEXT NOT NULL,
                value TEXT,
                ttl INTEGER,
                raw TEXT,
                FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS ports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER,
                host TEXT NOT NULL,
                port INTEGER NOT NULL,
                state TEXT,
                service TEXT,
                banner TEXT,
                response_time_ms REAL,
                FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS http_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER,
                url TEXT NOT NULL,
                status INTEGER,
                headers TEXT,
                content_type TEXT,
                content_length INTEGER,
                response_time_ms REAL,
                redirect_chain TEXT,
                error TEXT,
                FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS tls_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER,
                host TEXT NOT NULL,
                port INTEGER DEFAULT 443,
                tls_version TEXT,
                cipher TEXT,
                certificate_subject TEXT,
                certificate_issuer TEXT,
                not_before TEXT,
                not_after TEXT,
                days_remaining INTEGER,
                serial_number TEXT,
                san TEXT,
                error TEXT,
                FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS web_pages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER,
                url TEXT NOT NULL,
                depth INTEGER DEFAULT 0,
                status INTEGER,
                content_type TEXT,
                links TEXT,
                forms TEXT,
                scripts TEXT,
                stylesheets TEXT,
                FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER,
                format TEXT NOT NULL,
                content TEXT,
                created_at TEXT,
                FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
            );

            -- Indexes
            CREATE INDEX IF NOT EXISTS idx_assets_value ON assets(value);
            CREATE INDEX IF NOT EXISTS idx_assets_type ON assets(type);
            CREATE INDEX IF NOT EXISTS idx_scans_target ON scans(target);
            CREATE INDEX IF NOT EXISTS idx_scans_status ON scans(status);
            CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
            CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
            CREATE INDEX IF NOT EXISTS idx_dns_scan ON dns_records(scan_id);
            CREATE INDEX IF NOT EXISTS idx_ports_scan ON ports(scan_id);
            CREATE INDEX IF NOT EXISTS idx_http_scan ON http_results(scan_id);
            CREATE INDEX IF NOT EXISTS idx_tls_scan ON tls_results(scan_id);
            CREATE INDEX IF NOT EXISTS idx_web_scan ON web_pages(scan_id);
        """)


    def _ensure_columns(self, conn: sqlite3.Connection):
        """Ensure all expected columns exist (handles schema updates)."""
        expected_columns = {
            "findings": [
                ("category", "TEXT"),
                ("target", "TEXT"),
                ("created_at", "TEXT"),
            ],
            "scans": [
                ("finding_count", "INTEGER DEFAULT 0"),
                ("risk_score", "REAL DEFAULT 0.0"),
            ],
            "assets": [
                ("tags", "TEXT"),
                ("notes", "TEXT"),
            ],
            "dns_records": [
                ("ttl", "INTEGER"),
                ("raw", "TEXT"),
            ],
            "ports": [
                ("banner", "TEXT"),
                ("response_time_ms", "REAL"),
            ],
            "http_results": [
                ("redirect_chain", "TEXT"),
                ("error", "TEXT"),
            ],
            "tls_results": [
                ("days_remaining", "INTEGER"),
                ("serial_number", "TEXT"),
                ("san", "TEXT"),
                ("error", "TEXT"),
            ],
            "web_pages": [
                ("depth", "INTEGER DEFAULT 0"),
                ("links", "TEXT"),
                ("forms", "TEXT"),
                ("scripts", "TEXT"),
                ("stylesheets", "TEXT"),
            ],
            "reports": [
                ("created_at", "TEXT"),
            ],
        }
        for table, columns in expected_columns.items():
            cursor = conn.execute(f"PRAGMA table_info({table})")
            existing = {row[1] for row in cursor.fetchall()}
            for col, col_type in columns:
                if col not in existing:
                    try:
                        conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {col_type}")
                    except sqlite3.OperationalError:
                        pass

    def _ensure_schema_version(self, conn: sqlite3.Connection):
        """Track schema version for migrations."""
        conn.execute("""
            CREATE TABLE IF NOT EXISTS schema_version (
                version INTEGER PRIMARY KEY,
                applied_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)
        cursor = conn.execute("SELECT MAX(version) FROM schema_version")
        version = cursor.fetchone()[0] or 0
        if version < 1:
            conn.execute("INSERT INTO schema_version (version) VALUES (1)")

    def execute(self, query: str, params: Tuple = ()) -> List[sqlite3.Row]:
        """Execute a query and return results."""
        with self.connection() as conn:
            cursor = conn.execute(query, params)
            return cursor.fetchall()

    def execute_one(self, query: str, params: Tuple = ()) -> Optional[sqlite3.Row]:
        """Execute a query and return single result."""
        results = self.execute(query, params)
        return results[0] if results else None

    def insert(self, table: str, data: Dict[str, Any]) -> int:
        """Insert a row and return the ID."""
        columns = ", ".join(data.keys())
        placeholders = ", ".join("?" * len(data))
        query = f"INSERT INTO {table} ({columns}) VALUES ({placeholders})"
        with self.connection() as conn:
            cursor = conn.execute(query, tuple(data.values()))
            return cursor.lastrowid

    def update(self, table: str, data: Dict[str, Any], where: str, where_params: Tuple) -> int:
        """Update rows and return affected count."""
        sets = ", ".join(f"{k} = ?" for k in data.keys())
        query = f"UPDATE {table} SET {sets} WHERE {where}"
        with self.connection() as conn:
            cursor = conn.execute(query, tuple(data.values()) + where_params)
            return cursor.rowcount


# Global database instance
db = Database()
