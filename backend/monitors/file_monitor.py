"""
EDR Local - File Monitor
Watches configured filesystem paths using the watchdog library.
Hashes files on change, runs threat detection, and batches events
to SocketIO at a configurable interval.
"""

import threading
import logging
import hashlib
import queue
import time
import os
from datetime import datetime
from typing import Optional, List

from watchdog.observers import Observer
from watchdog.events import (
    FileSystemEventHandler, FileCreatedEvent, FileModifiedEvent,
    FileDeletedEvent, FileMovedEvent, FileSystemEvent
)

logger = logging.getLogger(__name__)


class _EDREventHandler(FileSystemEventHandler):
    """Watchdog event handler that puts events into a queue for batch processing."""

    def __init__(self, event_queue: queue.Queue, max_hash_size: int):
        super().__init__()
        self.event_queue = event_queue
        self.max_hash_size = max_hash_size

    def on_created(self, event: FileSystemEvent):
        if not event.is_directory:
            self._enqueue(event, 'created')

    def on_modified(self, event: FileSystemEvent):
        if not event.is_directory:
            self._enqueue(event, 'modified')

    def on_deleted(self, event: FileSystemEvent):
        if not event.is_directory:
            self._enqueue(event, 'deleted')

    def on_moved(self, event: FileSystemEvent):
        if not event.is_directory:
            self._enqueue(event, 'moved', dest_path=getattr(event, 'dest_path', None))

    def _enqueue(self, event: FileSystemEvent, event_type: str, dest_path: str = None):
        try:
            path = event.src_path
            size = None
            hash_after = None

            if event_type in ('created', 'modified'):
                try:
                    stat = os.stat(path)
                    size = stat.st_size
                    if size <= self.max_hash_size:
                        hash_after = _md5_file(path)
                except (OSError, PermissionError):
                    pass

            item = {
                'event_type': event_type,
                'path': dest_path if (event_type == 'moved' and dest_path) else path,
                'src_path': path if event_type == 'moved' else path,
                'size': size,
                'hash_after': hash_after,
                'timestamp': datetime.utcnow().isoformat(),
            }
            self.event_queue.put_nowait(item)
        except queue.Full:
            pass  # Drop events if queue is overwhelmed
        except Exception as e:
            logger.debug("Enqueue error: %s", e)


class FileMonitor:
    """
    Starts watchdog observers on configured directories.
    Batches and processes events at a fixed interval.
    """

    QUEUE_MAX_SIZE = 1000

    def __init__(self, db, threat_detector, socketio, config):
        self.db = db
        self.detector = threat_detector
        self.socketio = socketio
        self.config = config

        self._running = False
        self._observer: Optional[Observer] = None
        self._batch_thread: Optional[threading.Thread] = None
        self._event_queue: queue.Queue = queue.Queue(maxsize=self.QUEUE_MAX_SIZE)

    def start(self):
        """Start watchdog observer and batch-processing thread."""
        if self._running:
            return
        if not self.config.WATCHED_PATHS:
            logger.warning("FileMonitor: no valid watched paths configured, skipping")
            return

        self._running = True

        # Start watchdog observer
        self._observer = Observer()
        handler = _EDREventHandler(
            event_queue=self._event_queue,
            max_hash_size=self.config.MAX_HASH_FILE_SIZE,
        )
        for path in self.config.WATCHED_PATHS:
            try:
                # recursive=False for dirs like /etc to avoid deep traversal
                recursive = path in ('/tmp', '/var/tmp', os.path.expanduser('~'))
                self._observer.schedule(handler, path, recursive=recursive)
                logger.info("FileMonitor watching: %s (recursive=%s)", path, recursive)
            except Exception as e:
                logger.warning("Could not watch path %s: %s", path, e)

        try:
            self._observer.start()
        except Exception as e:
            logger.error("Watchdog observer start failed: %s", e)
            self._running = False
            return

        # Start batch processing thread
        self._batch_thread = threading.Thread(
            target=self._batch_loop, daemon=True, name='FileMonitorBatch'
        )
        self._batch_thread.start()
        logger.info("FileMonitor started, watching %d paths", len(self.config.WATCHED_PATHS))

    def stop(self):
        """Stop watchdog and batch thread."""
        self._running = False
        if self._observer:
            try:
                self._observer.stop()
                self._observer.join(timeout=5)
            except Exception as e:
                logger.debug("Observer stop error: %s", e)
        if self._batch_thread:
            self._batch_thread.join(timeout=5)
        logger.info("FileMonitor stopped")

    def _batch_loop(self):
        """Drain the event queue every FILE_BATCH_INTERVAL seconds."""
        while self._running:
            time.sleep(self.config.FILE_BATCH_INTERVAL)
            batch: List[dict] = []
            try:
                while True:
                    batch.append(self._event_queue.get_nowait())
            except queue.Empty:
                pass

            for event in batch:
                try:
                    self._process_event(event)
                except Exception as e:
                    logger.error("File event processing error: %s", e)

    def _process_event(self, event: dict):
        """Threat-check and store a single file event."""
        is_suspicious, reasons, severity = self.detector.check_file_event(event)

        alert_id = None
        if is_suspicious:
            msg = '; '.join(reasons)
            alert_id = self.db.add_alert(
                severity=severity,
                category='file',
                title=f"Suspicious file {event['event_type']}: {os.path.basename(event['path'])}",
                message=f"{event['path']} — {msg}",
                source='file_monitor'
            )
            logger.warning("Suspicious file event: %s %s — %s",
                           event['event_type'], event['path'], msg)

        event['is_suspicious'] = is_suspicious
        event['alert_id'] = alert_id
        self.db.add_file_event(event)

        payload = {**event, 'reasons': reasons}
        self.socketio.emit('file_event', payload, room='files')
        if is_suspicious:
            self.socketio.emit('file_alert', {
                'alert_id': alert_id,
                'severity': severity,
                'title': f"Suspicious file event: {event['path']}",
                'message': '; '.join(reasons),
                'event': event,
            }, room='files')


# ------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------

def _md5_file(path: str) -> Optional[str]:
    """Compute MD5 hash of a file. Returns None on error."""
    try:
        h = hashlib.md5()
        with open(path, 'rb') as f:
            for chunk in iter(lambda: f.read(65536), b''):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None
