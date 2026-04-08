"""
EDR Local - Process Monitor
Continuously monitors running processes using psutil, detects new/terminated
processes, and emits real-time events via Flask-SocketIO.
"""

import threading
import logging
import time
import platform
from datetime import datetime
from typing import Optional

import psutil

logger = logging.getLogger(__name__)


class ProcessMonitor:
    """
    Monitors running processes at a configurable interval.
    Tracks which PIDs are new vs. terminated between polls.
    Runs threat detection on new processes and creates alerts.
    """

    def __init__(self, db, threat_detector, socketio, config):
        self.db = db
        self.detector = threat_detector
        self.socketio = socketio
        self.config = config

        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._known_pids: dict = {}  # pid -> process snapshot dict
        self._lock = threading.Lock()

        # Stats cycle counter
        self._stats_counter = 0
        self._stats_emit_every = max(1, round(5 / config.PROCESS_INTERVAL))  # emit stats ~every 5s

    def start(self):
        """Start the background monitoring thread."""
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._run, daemon=True, name='ProcessMonitor')
        self._thread.start()
        logger.info("ProcessMonitor started (interval=%ds)", self.config.PROCESS_INTERVAL)

    def stop(self):
        """Stop the monitoring thread gracefully."""
        self._running = False
        if self._thread:
            self._thread.join(timeout=10)
        logger.info("ProcessMonitor stopped")

    def _run(self):
        """Main monitoring loop."""
        # Warm up: populate known_pids without alerting
        self._bootstrap()

        while self._running:
            try:
                self._poll()
            except Exception as e:
                logger.error("ProcessMonitor poll error: %s", e, exc_info=True)
            time.sleep(self.config.PROCESS_INTERVAL)

    def _bootstrap(self):
        """Snapshot existing processes without generating alerts (baseline)."""
        try:
            attrs = ['pid', 'name', 'exe', 'cmdline', 'username', 'status',
                     'cpu_percent', 'memory_info', 'create_time', 'ppid']
            with self._lock:
                for proc in psutil.process_iter(attrs):
                    try:
                        info = proc.info
                        self._known_pids[info['pid']] = info
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pass
            logger.info("ProcessMonitor bootstrap: %d existing processes", len(self._known_pids))
        except Exception as e:
            logger.error("Bootstrap error: %s", e)

    def _poll(self):
        """Single poll cycle: detect new/terminated processes."""
        attrs = ['pid', 'name', 'exe', 'cmdline', 'username', 'status',
                 'cpu_percent', 'memory_info', 'create_time', 'ppid']
        current_pids: dict = {}

        for proc in psutil.process_iter(attrs):
            try:
                info = proc.info
                pid = info['pid']
                if pid is not None:
                    current_pids[pid] = info
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                pass

        with self._lock:
            prev_pids = set(self._known_pids.keys())
            curr_pids = set(current_pids.keys())

            new_pids = curr_pids - prev_pids
            terminated_pids = prev_pids - curr_pids

            for pid in new_pids:
                self._handle_new_process(current_pids[pid])

            for pid in terminated_pids:
                self._handle_terminated_process(self._known_pids[pid])

            self._known_pids = current_pids

        # Emit system stats periodically
        self._stats_counter += 1
        if self._stats_counter >= self._stats_emit_every:
            self._stats_counter = 0
            self._emit_system_stats()

    def _handle_new_process(self, info: dict):
        """Process a newly-seen process: check threats, store event, emit."""
        try:
            proc_data = _normalize_proc_info(info)
            is_suspicious, reasons, severity = self.detector.check_process(proc_data)

            alert_id = None
            if is_suspicious:
                msg = '; '.join(reasons)
                alert_id = self.db.add_alert(
                    severity=severity,
                    category='process',
                    title=f"Suspicious process: {proc_data['name']}",
                    message=f"PID {proc_data['pid']} — {msg}",
                    source='process_monitor'
                )
                logger.warning("Suspicious process detected: %s (PID %s) — %s",
                               proc_data['name'], proc_data['pid'], msg)

            proc_data['is_suspicious'] = is_suspicious
            proc_data['alert_id'] = alert_id
            proc_data['event_type'] = 'new'
            self.db.add_process_event(proc_data)

            # SocketIO emit (non-blocking)
            payload = {**proc_data, 'is_suspicious': is_suspicious, 'reasons': reasons}
            self.socketio.emit('process_new', payload, room='processes')
            if is_suspicious:
                self.socketio.emit('process_alert', {
                    'alert_id': alert_id,
                    'severity': severity,
                    'title': f"Suspicious process: {proc_data['name']}",
                    'message': '; '.join(reasons),
                    'pid': proc_data['pid'],
                    'name': proc_data['name'],
                }, room='processes')
        except Exception as e:
            logger.error("Error handling new process PID %s: %s", info.get('pid'), e)

    def _handle_terminated_process(self, info: dict):
        """Record and emit a process termination event."""
        try:
            proc_data = _normalize_proc_info(info)
            proc_data['event_type'] = 'terminated'
            proc_data['is_suspicious'] = False
            self.db.add_process_event(proc_data)
            self.socketio.emit('process_terminated', {
                'pid': proc_data['pid'],
                'name': proc_data['name'],
                'timestamp': datetime.utcnow().isoformat(),
            }, room='processes')
        except Exception as e:
            logger.error("Error handling terminated process: %s", e)

    def _emit_system_stats(self):
        """Emit CPU, memory, disk stats via SocketIO."""
        try:
            stats = self.get_system_info()
            self.socketio.emit('system_stats', stats, room='processes')
        except Exception as e:
            logger.debug("system_stats emit error: %s", e)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def get_current_processes(self) -> list:
        """Return a snapshot of all currently running processes."""
        attrs = ['pid', 'name', 'exe', 'cmdline', 'username', 'status',
                 'cpu_percent', 'memory_info', 'create_time', 'ppid']
        result = []
        for proc in psutil.process_iter(attrs):
            try:
                info = proc.info
                proc_data = _normalize_proc_info(info)
                is_suspicious, _, _ = self.detector.check_process(proc_data)
                proc_data['is_suspicious'] = is_suspicious
                result.append(proc_data)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                pass
        return sorted(result, key=lambda p: p.get('cpu_percent', 0), reverse=True)

    def get_system_info(self) -> dict:
        """Return current system resource metrics."""
        try:
            cpu = psutil.cpu_percent(interval=None)
            mem = psutil.virtual_memory()
            disk = psutil.disk_usage('/')
            boot_time = psutil.boot_time()

            return {
                'cpu_percent': round(cpu, 1),
                'memory_percent': round(mem.percent, 1),
                'memory_used_mb': round(mem.used / 1024 / 1024, 1),
                'memory_total_mb': round(mem.total / 1024 / 1024, 1),
                'disk_percent': round(disk.percent, 1),
                'disk_used_gb': round(disk.used / 1024 / 1024 / 1024, 2),
                'disk_total_gb': round(disk.total / 1024 / 1024 / 1024, 2),
                'boot_time': datetime.fromtimestamp(boot_time).isoformat(),
                'hostname': platform.node(),
                'platform': platform.system(),
                'platform_version': platform.version(),
                'timestamp': datetime.utcnow().isoformat(),
            }
        except Exception as e:
            logger.error("get_system_info error: %s", e)
            return {}


# ------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------

def _normalize_proc_info(info: dict) -> dict:
    """Convert a psutil process info dict to our normalized format."""
    mem_info = info.get('memory_info')
    memory_mb = round(mem_info.rss / 1024 / 1024, 2) if mem_info else 0

    cmdline = info.get('cmdline')
    if isinstance(cmdline, list):
        cmdline = ' '.join(cmdline)
    cmdline = (cmdline or '')[:1000]  # truncate very long command lines

    return {
        'pid': info.get('pid'),
        'name': info.get('name') or '',
        'exe': info.get('exe') or '',
        'cmdline': cmdline,
        'user': info.get('username') or '',
        'ppid': info.get('ppid'),
        'status': info.get('status') or '',
        'cpu_percent': round(info.get('cpu_percent') or 0, 2),
        'memory_mb': memory_mb,
        'create_time': (
            datetime.fromtimestamp(info['create_time']).isoformat()
            if info.get('create_time') else None
        ),
        'timestamp': datetime.utcnow().isoformat(),
    }
