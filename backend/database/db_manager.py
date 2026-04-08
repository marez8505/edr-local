"""
EDR Local - Database Manager
Thread-safe SQLite database operations for all EDR data.
"""

import sqlite3
import threading
import logging
import json
import time
from datetime import datetime
from contextlib import contextmanager

logger = logging.getLogger(__name__)


class DatabaseManager:
    """
    Thread-safe SQLite database manager.
    Uses a per-thread connection approach with a global lock for writes.
    """

    def __init__(self, db_path: str):
        self.db_path = db_path
        self._lock = threading.Lock()
        self._local = threading.local()

    def _get_conn(self) -> sqlite3.Connection:
        """Return a per-thread SQLite connection."""
        if not hasattr(self._local, 'conn') or self._local.conn is None:
            conn = sqlite3.connect(self.db_path, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA foreign_keys=ON")
            self._local.conn = conn
        return self._local.conn

    @contextmanager
    def _db(self, write=False):
        """Context manager yielding a cursor; commits/rolls back automatically."""
        conn = self._get_conn()
        if write:
            self._lock.acquire()
        try:
            cursor = conn.cursor()
            yield cursor
            if write:
                conn.commit()
        except Exception:
            if write:
                conn.rollback()
            raise
        finally:
            if write:
                self._lock.release()

    # ------------------------------------------------------------------
    # Schema initialization
    # ------------------------------------------------------------------

    def initialize(self):
        """Create all tables and seed default data."""
        with self._db(write=True) as cur:
            cur.executescript("""
                CREATE TABLE IF NOT EXISTS auth (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    password_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    category TEXT NOT NULL,
                    title TEXT NOT NULL,
                    message TEXT NOT NULL,
                    source TEXT NOT NULL,
                    acknowledged INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS process_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    pid INTEGER,
                    name TEXT,
                    exe TEXT,
                    cmdline TEXT,
                    user TEXT,
                    ppid INTEGER,
                    status TEXT,
                    cpu_percent REAL DEFAULT 0,
                    memory_mb REAL DEFAULT 0,
                    is_suspicious INTEGER NOT NULL DEFAULT 0,
                    alert_id INTEGER
                );

                CREATE TABLE IF NOT EXISTS network_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    pid INTEGER,
                    process_name TEXT,
                    local_addr TEXT,
                    local_port INTEGER,
                    remote_addr TEXT,
                    remote_port INTEGER,
                    status TEXT,
                    protocol TEXT,
                    is_suspicious INTEGER NOT NULL DEFAULT 0,
                    alert_id INTEGER
                );

                CREATE TABLE IF NOT EXISTS file_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    path TEXT NOT NULL,
                    size INTEGER,
                    hash_before TEXT,
                    hash_after TEXT,
                    process_name TEXT,
                    is_suspicious INTEGER NOT NULL DEFAULT 0,
                    alert_id INTEGER
                );

                CREATE TABLE IF NOT EXISTS iocs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    ioc_type TEXT NOT NULL,
                    value TEXT NOT NULL,
                    description TEXT,
                    active INTEGER NOT NULL DEFAULT 1
                );

                CREATE TABLE IF NOT EXISTS baseline_processes (
                    name TEXT NOT NULL,
                    exe TEXT,
                    typical_user TEXT,
                    PRIMARY KEY (name, exe)
                );

                CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
                CREATE INDEX IF NOT EXISTS idx_process_events_timestamp ON process_events(timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_network_events_timestamp ON network_events(timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_file_events_timestamp ON file_events(timestamp DESC);
            """)

        self._seed_default_iocs()
        self._seed_default_settings()
        logger.info("Database initialized at %s", self.db_path)

    def _seed_default_iocs(self):
        """Seed well-known malware IOCs if not already present."""
        existing = self.get_iocs()
        if existing:
            return  # Already seeded

        defaults = [
            # Suspicious process names
            ('process_name', 'mimikatz', 'Credential dumping tool'),
            ('process_name', 'meterpreter', 'Metasploit payload'),
            ('process_name', 'cobalt', 'Cobalt Strike beacon'),
            ('process_name', 'empire', 'PowerShell Empire C2'),
            ('process_name', 'nc.exe', 'Netcat for Windows'),
            ('process_name', 'ncat.exe', 'Ncat for Windows'),
            ('process_name', 'psexec', 'Remote execution tool (abuse indicator)'),
            ('process_name', 'pwdump', 'Password dumping tool'),
            # Suspicious ports
            ('port', '4444', 'Default Metasploit reverse shell port'),
            ('port', '4445', 'Common reverse shell port'),
            ('port', '1337', 'Common hacker port'),
            ('port', '31337', 'Classic backdoor port (leet)'),
            ('port', '5555', 'Common C2/ADB port'),
            ('port', '6666', 'Common malware/IRC port'),
            ('port', '9999', 'Common backdoor port'),
            ('port', '12345', 'Classic trojan port'),
            # Suspicious path keywords
            ('path_keyword', '/dev/shm', 'In-memory execution (Linux)'),
            ('path_keyword', '\\Temp\\', 'Execution from temp directory'),
            ('path_keyword', '\\AppData\\Local\\Temp\\', 'Execution from user temp'),
        ]
        now = datetime.utcnow().isoformat()
        with self._db(write=True) as cur:
            cur.executemany(
                "INSERT OR IGNORE INTO iocs (created_at, ioc_type, value, description) VALUES (?, ?, ?, ?)",
                [(now, ioc_type, value, desc) for ioc_type, value, desc in defaults]
            )

    def _seed_default_settings(self):
        """Seed default application settings."""
        defaults = {
            'sound_alerts': 'false',
            'alert_retention_days': '30',
            'event_retention_days': '7',
            'theme': 'dark',
        }
        with self._db(write=True) as cur:
            for key, value in defaults.items():
                cur.execute(
                    "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
                    (key, value)
                )

    # ------------------------------------------------------------------
    # Auth
    # ------------------------------------------------------------------

    def is_auth_configured(self) -> bool:
        with self._db() as cur:
            cur.execute("SELECT id FROM auth WHERE id = 1")
            return cur.fetchone() is not None

    def get_auth(self) -> dict | None:
        with self._db() as cur:
            cur.execute("SELECT * FROM auth WHERE id = 1")
            row = cur.fetchone()
            return dict(row) if row else None

    def set_auth(self, password_hash: str):
        now = datetime.utcnow().isoformat()
        with self._db(write=True) as cur:
            cur.execute(
                "INSERT OR REPLACE INTO auth (id, password_hash, created_at) VALUES (1, ?, ?)",
                (password_hash, now)
            )

    # ------------------------------------------------------------------
    # Settings
    # ------------------------------------------------------------------

    def get_settings(self) -> dict:
        with self._db() as cur:
            cur.execute("SELECT key, value FROM settings")
            return {row['key']: row['value'] for row in cur.fetchall()}

    def update_settings(self, data: dict):
        with self._db(write=True) as cur:
            for key, value in data.items():
                cur.execute(
                    "INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
                    (key, str(value))
                )

    # ------------------------------------------------------------------
    # Alerts
    # ------------------------------------------------------------------

    def add_alert(self, severity: str, category: str, title: str, message: str, source: str) -> int:
        now = datetime.utcnow().isoformat()
        with self._db(write=True) as cur:
            cur.execute(
                """INSERT INTO alerts (timestamp, severity, category, title, message, source, acknowledged)
                   VALUES (?, ?, ?, ?, ?, ?, 0)""",
                (now, severity, category, title, message, source)
            )
            return cur.lastrowid

    def get_alerts(self, severity: str = None, acknowledged: bool = None, limit: int = 100, offset: int = 0) -> list:
        query = "SELECT * FROM alerts WHERE 1=1"
        params = []
        if severity:
            query += " AND severity = ?"
            params.append(severity)
        if acknowledged is not None:
            query += " AND acknowledged = ?"
            params.append(1 if acknowledged else 0)
        query += " ORDER BY timestamp DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])
        with self._db() as cur:
            cur.execute(query, params)
            return [dict(row) for row in cur.fetchall()]

    def acknowledge_alert(self, alert_id: int):
        with self._db(write=True) as cur:
            cur.execute("UPDATE alerts SET acknowledged = 1 WHERE id = ?", (alert_id,))

    def clear_acknowledged_alerts(self):
        with self._db(write=True) as cur:
            cur.execute("DELETE FROM alerts WHERE acknowledged = 1")

    def get_unacknowledged_count(self) -> int:
        with self._db() as cur:
            cur.execute("SELECT COUNT(*) FROM alerts WHERE acknowledged = 0")
            return cur.fetchone()[0]

    # ------------------------------------------------------------------
    # Process Events
    # ------------------------------------------------------------------

    def add_process_event(self, data: dict) -> int:
        now = datetime.utcnow().isoformat()
        with self._db(write=True) as cur:
            cur.execute(
                """INSERT INTO process_events
                   (timestamp, event_type, pid, name, exe, cmdline, user, ppid, status,
                    cpu_percent, memory_mb, is_suspicious, alert_id)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    data.get('timestamp', now),
                    data.get('event_type', 'unknown'),
                    data.get('pid'),
                    data.get('name'),
                    data.get('exe'),
                    data.get('cmdline'),
                    data.get('user'),
                    data.get('ppid'),
                    data.get('status'),
                    data.get('cpu_percent', 0),
                    data.get('memory_mb', 0),
                    1 if data.get('is_suspicious') else 0,
                    data.get('alert_id'),
                )
            )
            return cur.lastrowid

    def get_process_events(self, limit: int = 100, offset: int = 0) -> list:
        with self._db() as cur:
            cur.execute(
                "SELECT * FROM process_events ORDER BY timestamp DESC LIMIT ? OFFSET ?",
                (limit, offset)
            )
            return [dict(row) for row in cur.fetchall()]

    # ------------------------------------------------------------------
    # Network Events
    # ------------------------------------------------------------------

    def add_network_event(self, data: dict) -> int:
        now = datetime.utcnow().isoformat()
        with self._db(write=True) as cur:
            cur.execute(
                """INSERT INTO network_events
                   (timestamp, event_type, pid, process_name, local_addr, local_port,
                    remote_addr, remote_port, status, protocol, is_suspicious, alert_id)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    data.get('timestamp', now),
                    data.get('event_type', 'unknown'),
                    data.get('pid'),
                    data.get('process_name'),
                    data.get('local_addr'),
                    data.get('local_port'),
                    data.get('remote_addr'),
                    data.get('remote_port'),
                    data.get('status'),
                    data.get('protocol', 'TCP'),
                    1 if data.get('is_suspicious') else 0,
                    data.get('alert_id'),
                )
            )
            return cur.lastrowid

    def get_network_events(self, limit: int = 100, offset: int = 0) -> list:
        with self._db() as cur:
            cur.execute(
                "SELECT * FROM network_events ORDER BY timestamp DESC LIMIT ? OFFSET ?",
                (limit, offset)
            )
            return [dict(row) for row in cur.fetchall()]

    # ------------------------------------------------------------------
    # File Events
    # ------------------------------------------------------------------

    def add_file_event(self, data: dict) -> int:
        now = datetime.utcnow().isoformat()
        with self._db(write=True) as cur:
            cur.execute(
                """INSERT INTO file_events
                   (timestamp, event_type, path, size, hash_before, hash_after,
                    process_name, is_suspicious, alert_id)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    data.get('timestamp', now),
                    data.get('event_type', 'unknown'),
                    data.get('path', ''),
                    data.get('size'),
                    data.get('hash_before'),
                    data.get('hash_after'),
                    data.get('process_name'),
                    1 if data.get('is_suspicious') else 0,
                    data.get('alert_id'),
                )
            )
            return cur.lastrowid

    def get_file_events(self, limit: int = 100, offset: int = 0) -> list:
        with self._db() as cur:
            cur.execute(
                "SELECT * FROM file_events ORDER BY timestamp DESC LIMIT ? OFFSET ?",
                (limit, offset)
            )
            return [dict(row) for row in cur.fetchall()]

    # ------------------------------------------------------------------
    # IOCs
    # ------------------------------------------------------------------

    def add_ioc(self, ioc_type: str, value: str, description: str = '') -> int:
        now = datetime.utcnow().isoformat()
        with self._db(write=True) as cur:
            cur.execute(
                "INSERT INTO iocs (created_at, ioc_type, value, description, active) VALUES (?, ?, ?, ?, 1)",
                (now, ioc_type, value, description)
            )
            return cur.lastrowid

    def get_iocs(self, active_only: bool = True) -> list:
        with self._db() as cur:
            if active_only:
                cur.execute("SELECT * FROM iocs WHERE active = 1 ORDER BY created_at DESC")
            else:
                cur.execute("SELECT * FROM iocs ORDER BY created_at DESC")
            return [dict(row) for row in cur.fetchall()]

    def delete_ioc(self, ioc_id: int):
        with self._db(write=True) as cur:
            cur.execute("UPDATE iocs SET active = 0 WHERE id = ?", (ioc_id,))

    # ------------------------------------------------------------------
    # Dashboard Summary
    # ------------------------------------------------------------------

    def get_dashboard_summary(self) -> dict:
        with self._db() as cur:
            # Alert counts by severity
            cur.execute(
                "SELECT severity, COUNT(*) as count FROM alerts WHERE acknowledged = 0 GROUP BY severity"
            )
            severity_counts = {row['severity']: row['count'] for row in cur.fetchall()}

            cur.execute("SELECT COUNT(*) FROM alerts WHERE acknowledged = 0")
            total_alerts = cur.fetchone()[0]

            cur.execute("SELECT COUNT(*) FROM alerts WHERE acknowledged = 0 AND severity = 'critical'")
            critical_count = cur.fetchone()[0]

            cur.execute("SELECT COUNT(*) FROM alerts WHERE acknowledged = 0 AND severity = 'high'")
            high_count = cur.fetchone()[0]

            cur.execute("SELECT COUNT(*) FROM alerts WHERE acknowledged = 0 AND severity = 'medium'")
            medium_count = cur.fetchone()[0]

            cur.execute("SELECT COUNT(*) FROM alerts WHERE acknowledged = 0 AND severity IN ('low','info')")
            low_count = cur.fetchone()[0]

            # Recent events counts
            cur.execute("SELECT COUNT(*) FROM process_events")
            total_process_events = cur.fetchone()[0]

            cur.execute("SELECT COUNT(*) FROM network_events")
            total_network_events = cur.fetchone()[0]

            cur.execute("SELECT COUNT(*) FROM file_events")
            total_file_events = cur.fetchone()[0]

            # Recent alerts
            cur.execute("SELECT * FROM alerts ORDER BY timestamp DESC LIMIT 5")
            recent_alerts = [dict(row) for row in cur.fetchall()]

            # Recent process events
            cur.execute("SELECT * FROM process_events ORDER BY timestamp DESC LIMIT 5")
            recent_processes = [dict(row) for row in cur.fetchall()]

            # Recent network events
            cur.execute("SELECT * FROM network_events ORDER BY timestamp DESC LIMIT 5")
            recent_network = [dict(row) for row in cur.fetchall()]

        return {
            'alerts': {
                'total': total_alerts,
                'critical': critical_count,
                'high': high_count,
                'medium': medium_count,
                'low': low_count,
                'by_severity': severity_counts,
            },
            'events': {
                'processes': total_process_events,
                'network': total_network_events,
                'files': total_file_events,
            },
            'recent_alerts': recent_alerts,
            'recent_processes': recent_processes,
            'recent_network': recent_network,
        }
