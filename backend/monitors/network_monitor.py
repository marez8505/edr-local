"""
EDR Local - Network Monitor
Monitors active network connections using psutil, detects new/closed connections,
runs threat detection, and emits real-time events via Flask-SocketIO.
"""

import threading
import logging
import time
from datetime import datetime
from typing import Optional

import psutil

logger = logging.getLogger(__name__)


class NetworkMonitor:
    """
    Polls network connections at a configurable interval.
    Tracks connection lifecycle (new vs. closed) and runs threat detection.
    """

    def __init__(self, db, threat_detector, socketio, config):
        self.db = db
        self.detector = threat_detector
        self.socketio = socketio
        self.config = config

        self._running = False
        self._thread: Optional[threading.Thread] = None
        # Track known connections by a stable key
        self._known_conns: dict = {}  # key -> conn_dict
        self._lock = threading.Lock()

    def start(self):
        """Start the background network monitoring thread."""
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._run, daemon=True, name='NetworkMonitor')
        self._thread.start()
        logger.info("NetworkMonitor started (interval=%ds)", self.config.NETWORK_INTERVAL)

    def stop(self):
        """Stop the monitoring thread gracefully."""
        self._running = False
        if self._thread:
            self._thread.join(timeout=10)
        logger.info("NetworkMonitor stopped")

    def _run(self):
        """Main monitoring loop."""
        # Bootstrap: record existing connections without alerting
        self._bootstrap()

        while self._running:
            try:
                self._poll()
            except Exception as e:
                logger.error("NetworkMonitor poll error: %s", e, exc_info=True)
            time.sleep(self.config.NETWORK_INTERVAL)

    def _bootstrap(self):
        """Snapshot existing connections as baseline."""
        try:
            conns = self._collect_connections()
            with self._lock:
                for conn in conns:
                    key = _conn_key(conn)
                    self._known_conns[key] = conn
            logger.info("NetworkMonitor bootstrap: %d existing connections", len(self._known_conns))
        except Exception as e:
            logger.error("NetworkMonitor bootstrap error: %s", e)

    def _poll(self):
        """Single poll: detect new and closed connections."""
        current_conns_list = self._collect_connections()
        current_conns = {_conn_key(c): c for c in current_conns_list}

        with self._lock:
            prev_keys = set(self._known_conns.keys())
            curr_keys = set(current_conns.keys())

            new_keys = curr_keys - prev_keys
            closed_keys = prev_keys - curr_keys

            for key in new_keys:
                self._handle_new_connection(current_conns[key])

            for key in closed_keys:
                self._handle_closed_connection(self._known_conns[key])

            self._known_conns = current_conns

    def _collect_connections(self) -> list:
        """Collect all network connections with process info."""
        result = []
        # Build pid->name map for efficient lookup
        pid_name_map = {}
        try:
            for proc in psutil.process_iter(['pid', 'name']):
                try:
                    pid_name_map[proc.pid] = proc.name()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
        except Exception:
            pass

        try:
            for conn in psutil.net_connections(kind='all'):
                try:
                    conn_dict = _normalize_connection(conn, pid_name_map)
                    if conn_dict:
                        result.append(conn_dict)
                except Exception:
                    pass
        except (psutil.AccessDenied, PermissionError) as e:
            logger.debug("net_connections access denied: %s", e)
        except Exception as e:
            logger.error("net_connections error: %s", e)

        return result

    def _handle_new_connection(self, conn: dict):
        """Process a new connection: threat check, store, emit."""
        try:
            is_suspicious, reasons, severity = self.detector.check_network_connection(conn)

            alert_id = None
            if is_suspicious:
                msg = '; '.join(reasons)
                remote = f"{conn.get('remote_addr', '')}:{conn.get('remote_port', '')}"
                alert_id = self.db.add_alert(
                    severity=severity,
                    category='network',
                    title=f"Suspicious connection: {conn.get('process_name', 'unknown')} → {remote}",
                    message=f"PID {conn.get('pid')} — {msg}",
                    source='network_monitor'
                )
                logger.warning("Suspicious connection: %s → %s — %s",
                               conn.get('process_name'), remote, msg)

            conn['event_type'] = 'new'
            conn['is_suspicious'] = is_suspicious
            conn['alert_id'] = alert_id
            self.db.add_network_event(conn)

            payload = {**conn, 'reasons': reasons}
            self.socketio.emit('connection_new', payload, room='network')
            if is_suspicious:
                self.socketio.emit('network_alert', {
                    'alert_id': alert_id,
                    'severity': severity,
                    'title': f"Suspicious connection from {conn.get('process_name', 'unknown')}",
                    'message': '; '.join(reasons),
                    'connection': conn,
                }, room='network')
        except Exception as e:
            logger.error("Error handling new connection: %s", e)

    def _handle_closed_connection(self, conn: dict):
        """Record a closed connection."""
        try:
            conn = dict(conn)
            conn['event_type'] = 'closed'
            self.db.add_network_event(conn)
            self.socketio.emit('connection_closed', conn, room='network')
        except Exception as e:
            logger.error("Error handling closed connection: %s", e)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def get_current_connections(self) -> list:
        """Return current live connections with threat assessment."""
        pid_name_map = {}
        try:
            for proc in psutil.process_iter(['pid', 'name']):
                try:
                    pid_name_map[proc.pid] = proc.name()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
        except Exception:
            pass

        result = []
        try:
            for conn in psutil.net_connections(kind='all'):
                conn_dict = _normalize_connection(conn, pid_name_map)
                if conn_dict:
                    is_suspicious, _, _ = self.detector.check_network_connection(conn_dict)
                    conn_dict['is_suspicious'] = is_suspicious
                    result.append(conn_dict)
        except (psutil.AccessDenied, PermissionError):
            logger.debug("get_current_connections: access denied")
        except Exception as e:
            logger.error("get_current_connections error: %s", e)
        return result


# ------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------

def _normalize_connection(conn, pid_name_map: dict) -> Optional[dict]:
    """Normalize a psutil sconn to our dict format. Returns None if invalid."""
    try:
        laddr = conn.laddr
        raddr = conn.raddr

        local_addr = laddr.ip if laddr else ''
        local_port = laddr.port if laddr else None
        remote_addr = raddr.ip if raddr else ''
        remote_port = raddr.port if raddr else None

        pid = conn.pid
        process_name = pid_name_map.get(pid, '') if pid else ''

        # Determine protocol
        family = getattr(conn, 'family', None)
        conn_type = getattr(conn, 'type', None)
        import socket as _socket
        if conn_type == _socket.SOCK_DGRAM:
            protocol = 'UDP'
        else:
            protocol = 'TCP'

        return {
            'pid': pid,
            'process_name': process_name,
            'local_addr': local_addr,
            'local_port': local_port,
            'remote_addr': remote_addr,
            'remote_port': remote_port,
            'status': conn.status or '',
            'protocol': protocol,
            'timestamp': datetime.utcnow().isoformat(),
        }
    except Exception:
        return None


def _conn_key(conn: dict) -> tuple:
    """Generate a stable key for a connection to track lifecycle."""
    return (
        conn.get('pid'),
        conn.get('local_addr'),
        conn.get('local_port'),
        conn.get('remote_addr'),
        conn.get('remote_port'),
        conn.get('protocol'),
    )


# Make Optional available
from typing import Optional
