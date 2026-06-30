"""
EDR Local - Main Flask Application
Provides HTTP REST API + WebSocket interface for the EDR dashboard.
Binds ONLY to 127.0.0.1 — no external access.
"""

import os
import sys
import logging
import logging.handlers
from datetime import datetime
from functools import wraps
from pathlib import Path

# Add backend directory to sys.path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from flask import (
    Flask, request, jsonify, session, send_from_directory,
    redirect, url_for, abort
)
from flask_socketio import SocketIO, emit, join_room, leave_room, disconnect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

from config import Config
from database.db_manager import DatabaseManager
from auth.auth_manager import AuthManager
from monitors.threat_detector import ThreatDetector
from monitors.process_monitor import ProcessMonitor
from monitors.network_monitor import NetworkMonitor
from monitors.file_monitor import FileMonitor

# ------------------------------------------------------------------
# Logging setup
# ------------------------------------------------------------------

def setup_logging(config: Config):
    fmt = logging.Formatter(
        '%(asctime)s [%(levelname)s] %(name)s: %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    root = logging.getLogger()
    root.setLevel(getattr(logging, config.LOG_LEVEL, logging.INFO))

    # Console handler
    ch = logging.StreamHandler()
    ch.setFormatter(fmt)
    root.addHandler(ch)

    # Rotating file handler
    try:
        fh = logging.handlers.RotatingFileHandler(
            config.LOG_FILE, maxBytes=5 * 1024 * 1024, backupCount=3
        )
        fh.setFormatter(fmt)
        root.addHandler(fh)
    except Exception as e:
        print(f"Warning: could not open log file: {e}")


logger = logging.getLogger(__name__)

# ------------------------------------------------------------------
# App factory
# ------------------------------------------------------------------

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FRONTEND_DIR = os.path.join(BASE_DIR, 'frontend')


def create_app():
    app = Flask(
        __name__,
        static_folder=FRONTEND_DIR,
        static_url_path='',
    )
    config = Config()
    app.config.from_object(config)
    app.secret_key = config.SECRET_KEY
    app.config['PERMANENT_SESSION_LIFETIME'] = config.PERMANENT_SESSION_LIFETIME

    setup_logging(config)

    # ------------------------------------------------------------------
    # Extensions
    # ------------------------------------------------------------------
    socketio = SocketIO(
        app,
        cors_allowed_origins=[],          # no external origins
        async_mode='threading',
        logger=False,
        engineio_logger=False,
    )

    limiter = Limiter(
        get_remote_address,
        app=app,
        default_limits=[],
        storage_uri='memory://',
    )

    # ------------------------------------------------------------------
    # Services
    # ------------------------------------------------------------------
    db = DatabaseManager(config.DB_PATH)
    db.initialize()

    auth_mgr = AuthManager(db)
    detector = ThreatDetector(db)

    process_monitor = ProcessMonitor(db, detector, socketio, config)
    network_monitor = NetworkMonitor(db, detector, socketio, config)
    file_monitor = FileMonitor(db, detector, socketio, config)

    # ------------------------------------------------------------------
    # Auth helpers
    # ------------------------------------------------------------------

    def login_required(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if not session.get('authenticated'):
                if request.is_json or request.path.startswith('/api/'):
                    return jsonify({'error': 'Unauthorized', 'code': 401}), 401
                return redirect('/login')
            return f(*args, **kwargs)
        return decorated

    def ws_authenticated():
        """Check WebSocket session authentication."""
        return session.get('authenticated', False)

    # ------------------------------------------------------------------
    # Frontend routes
    # ------------------------------------------------------------------

    @app.route('/')
    def index():
        if not auth_mgr.is_configured():
            return redirect('/setup')
        if not session.get('authenticated'):
            return redirect('/login')
        return send_from_directory(FRONTEND_DIR, 'index.html')

    @app.route('/login')
    def login_page():
        if not auth_mgr.is_configured():
            return redirect('/setup')
        if session.get('authenticated'):
            return redirect('/')
        return send_from_directory(FRONTEND_DIR, 'login.html')

    @app.route('/setup')
    def setup_page():
        if auth_mgr.is_configured():
            return redirect('/login')
        return send_from_directory(FRONTEND_DIR, 'setup.html')

    # Serve CSS, JS, and other static assets
    @app.route('/css/<path:filename>')
    def serve_css(filename):
        return send_from_directory(os.path.join(FRONTEND_DIR, 'css'), filename)

    @app.route('/js/<path:filename>')
    def serve_js(filename):
        return send_from_directory(os.path.join(FRONTEND_DIR, 'js'), filename)

    # ------------------------------------------------------------------
    # Auth API
    # ------------------------------------------------------------------

    @app.route('/api/auth/setup', methods=['POST'])
    def api_auth_setup():
        if auth_mgr.is_configured():
            return jsonify({'error': 'Already configured'}), 400
        data = request.get_json(force=True) or {}
        password = data.get('password', '')
        confirm = data.get('confirm', '')
        if not password:
            return jsonify({'error': 'Password is required'}), 400
        if len(password) < 8:
            return jsonify({'error': 'Password must be at least 8 characters'}), 400
        if password != confirm:
            return jsonify({'error': 'Passwords do not match'}), 400
        if auth_mgr.set_password(password):
            session['authenticated'] = True
            session.permanent = True
            logger.info("Initial password configured")
            return jsonify({'success': True, 'redirect': '/'})
        return jsonify({'error': 'Failed to set password'}), 500

    @app.route('/api/auth/login', methods=['POST'])
    @limiter.limit(config.LOGIN_RATE_LIMIT)
    def api_auth_login():
        if not auth_mgr.is_configured():
            return jsonify({'error': 'Not configured', 'redirect': '/setup'}), 400
        data = request.get_json(force=True) or {}
        password = data.get('password', '')
        if auth_mgr.verify_password(password):
            session['authenticated'] = True
            session.permanent = True
            logger.info("Successful login from %s", request.remote_addr)
            return jsonify({'success': True, 'redirect': '/'})
        logger.warning("Failed login attempt from %s", request.remote_addr)
        return jsonify({'error': 'Invalid password'}), 401

    @app.route('/api/auth/logout', methods=['POST'])
    def api_auth_logout():
        session.clear()
        return jsonify({'success': True, 'redirect': '/login'})

    @app.route('/api/auth/status', methods=['GET'])
    def api_auth_status():
        return jsonify({
            'authenticated': bool(session.get('authenticated')),
            'configured': auth_mgr.is_configured(),
        })

    # ------------------------------------------------------------------
    # Dashboard API
    # ------------------------------------------------------------------

    @app.route('/api/dashboard/summary', methods=['GET'])
    @login_required
    def api_dashboard_summary():
        try:
            summary = db.get_dashboard_summary()
            sys_info = process_monitor.get_system_info()
            summary['system'] = sys_info
            summary['unacknowledged_alerts'] = db.get_unacknowledged_count()
            return jsonify(summary)
        except Exception as e:
            logger.error("Dashboard summary error: %s", e)
            return jsonify({'error': str(e)}), 500

    # ------------------------------------------------------------------
    # Alerts API
    # ------------------------------------------------------------------

    @app.route('/api/alerts', methods=['GET'])
    @login_required
    def api_alerts():
        severity = request.args.get('severity')
        acknowledged = request.args.get('acknowledged')
        limit = min(int(request.args.get('limit', 100)), 500)
        offset = int(request.args.get('offset', 0))

        ack_filter = None
        if acknowledged == 'true':
            ack_filter = True
        elif acknowledged == 'false':
            ack_filter = False

        alerts = db.get_alerts(severity=severity, acknowledged=ack_filter,
                               limit=limit, offset=offset)
        return jsonify({'alerts': alerts, 'count': len(alerts)})

    @app.route('/api/alerts/<int:alert_id>/acknowledge', methods=['POST'])
    @login_required
    def api_alert_acknowledge(alert_id):
        db.acknowledge_alert(alert_id)
        return jsonify({'success': True})

    @app.route('/api/alerts/clear', methods=['POST'])
    @login_required
    def api_alerts_clear():
        db.clear_acknowledged_alerts()
        return jsonify({'success': True})

    # ------------------------------------------------------------------
    # Processes API
    # ------------------------------------------------------------------

    @app.route('/api/processes', methods=['GET'])
    @login_required
    def api_processes():
        try:
            procs = process_monitor.get_current_processes()
            return jsonify({'processes': procs, 'count': len(procs)})
        except Exception as e:
            logger.error("get_processes error: %s", e)
            return jsonify({'error': str(e)}), 500

    @app.route('/api/processes/events', methods=['GET'])
    @login_required
    def api_process_events():
        limit = min(int(request.args.get('limit', 100)), 500)
        offset = int(request.args.get('offset', 0))
        events = db.get_process_events(limit=limit, offset=offset)
        return jsonify({'events': events, 'count': len(events)})

    # ------------------------------------------------------------------
    # Network API
    # ------------------------------------------------------------------

    @app.route('/api/network/connections', methods=['GET'])
    @login_required
    def api_network_connections():
        try:
            conns = network_monitor.get_current_connections()
            return jsonify({'connections': conns, 'count': len(conns)})
        except Exception as e:
            logger.error("get_connections error: %s", e)
            return jsonify({'error': str(e)}), 500

    @app.route('/api/network/events', methods=['GET'])
    @login_required
    def api_network_events():
        limit = min(int(request.args.get('limit', 100)), 500)
        offset = int(request.args.get('offset', 0))
        events = db.get_network_events(limit=limit, offset=offset)
        return jsonify({'events': events, 'count': len(events)})

    # ------------------------------------------------------------------
    # Files API
    # ------------------------------------------------------------------

    @app.route('/api/files/events', methods=['GET'])
    @login_required
    def api_file_events():
        limit = min(int(request.args.get('limit', 100)), 500)
        offset = int(request.args.get('offset', 0))
        events = db.get_file_events(limit=limit, offset=offset)
        return jsonify({'events': events, 'count': len(events)})

    # ------------------------------------------------------------------
    # System API
    # ------------------------------------------------------------------

    @app.route('/api/system/info', methods=['GET'])
    @login_required
    def api_system_info():
        try:
            info = process_monitor.get_system_info()
            return jsonify(info)
        except Exception as e:
            return jsonify({'error': str(e)}), 500

    # ------------------------------------------------------------------
    # IOC API
    # ------------------------------------------------------------------

    @app.route('/api/ioc', methods=['GET'])
    @login_required
    def api_ioc_list():
        iocs = db.get_iocs()
        return jsonify({'iocs': iocs, 'count': len(iocs)})

    @app.route('/api/ioc', methods=['POST'])
    @login_required
    def api_ioc_add():
        data = request.get_json(force=True) or {}
        ioc_type = data.get('ioc_type', '').strip()
        value = data.get('value', '').strip()
        description = data.get('description', '').strip()

        valid_types = {'process_name', 'ip', 'port', 'path_keyword', 'hash'}
        if ioc_type not in valid_types:
            return jsonify({'error': f'Invalid ioc_type. Must be one of: {", ".join(valid_types)}'}), 400
        if not value:
            return jsonify({'error': 'Value is required'}), 400

        ioc_id = db.add_ioc(ioc_type, value, description)
        detector.reload_iocs()  # Refresh detector with new IOC
        logger.info("IOC added: type=%s value=%s", ioc_type, value)
        return jsonify({'success': True, 'id': ioc_id}), 201

    @app.route('/api/ioc/<int:ioc_id>', methods=['DELETE'])
    @login_required
    def api_ioc_delete(ioc_id):
        db.delete_ioc(ioc_id)
        detector.reload_iocs()
        logger.info("IOC deleted: id=%d", ioc_id)
        return jsonify({'success': True})

    # ------------------------------------------------------------------
    # Settings API
    # ------------------------------------------------------------------

    @app.route('/api/settings', methods=['GET'])
    @login_required
    def api_settings_get():
        return jsonify(db.get_settings())

    @app.route('/api/settings', methods=['POST'])
    @login_required
    def api_settings_update():
        data = request.get_json(force=True) or {}
        allowed_keys = {'sound_alerts', 'alert_retention_days', 'event_retention_days', 'theme'}
        filtered = {k: v for k, v in data.items() if k in allowed_keys}
        db.update_settings(filtered)
        return jsonify({'success': True, 'updated': list(filtered.keys())})

    # ------------------------------------------------------------------
    # WebSocket events
    # ------------------------------------------------------------------

    @socketio.on('connect')
    def ws_connect():
        if not ws_authenticated():
            logger.debug("WebSocket rejected: unauthenticated")
            return False  # Reject connection
        logger.debug("WebSocket connected: %s", request.sid)

    @socketio.on('disconnect')
    def ws_disconnect():
        logger.debug("WebSocket disconnected: %s", request.sid)

    @socketio.on('subscribe')
    def ws_subscribe(data):
        if not ws_authenticated():
            return
        rooms = data.get('rooms', []) if isinstance(data, dict) else []
        valid_rooms = {'processes', 'network', 'files', 'alerts'}
        for room in rooms:
            if room in valid_rooms:
                join_room(room)
                logger.debug("Client %s joined room: %s", request.sid, room)

    @socketio.on('unsubscribe')
    def ws_unsubscribe(data):
        rooms = data.get('rooms', []) if isinstance(data, dict) else []
        for room in rooms:
            leave_room(room)

    @socketio.on('ping_edr')
    def ws_ping():
        if ws_authenticated():
            emit('pong_edr', {'timestamp': datetime.utcnow().isoformat()})

    # ------------------------------------------------------------------
    # Error handlers
    # ------------------------------------------------------------------

    @app.errorhandler(404)
    def not_found(e):
        if request.path.startswith('/api/'):
            return jsonify({'error': 'Not found'}), 404
        return redirect('/')

    @app.errorhandler(429)
    def rate_limited(e):
        return jsonify({'error': 'Too many requests. Try again later.'}), 429

    @app.errorhandler(500)
    def internal_error(e):
        logger.error("Internal server error: %s", e)
        return jsonify({'error': 'Internal server error'}), 500

    # ------------------------------------------------------------------
    # Start monitors on first request
    # ------------------------------------------------------------------

    _monitors_started = [False]

    @app.before_request
    def start_monitors_once():
        if not _monitors_started[0]:
            _monitors_started[0] = True
            process_monitor.start()
            network_monitor.start()
            file_monitor.start()
            logger.info("All monitors started")

    return app, socketio, config


# ------------------------------------------------------------------
# Entry point
# ------------------------------------------------------------------

if __name__ == '__main__':
    app, socketio, config = create_app()
    logger.info("=" * 60)
    logger.info("EDR Local starting on http://%s:%d", config.HOST, config.PORT)
    logger.info("Bind address: %s (localhost only)", config.HOST)
    logger.info("=" * 60)
    socketio.run(
        app,
        host=config.HOST,   # ALWAYS 127.0.0.1
        port=config.PORT,
        debug=False,
        use_reloader=False,  # Disable reloader to prevent double-starting monitors
        log_output=False,
    )
