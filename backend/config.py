"""
EDR Local - Configuration
Centralizes all application settings and path management.
"""

import os
import secrets
import platform

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(BASE_DIR, 'data')
LOG_DIR = os.path.join(BASE_DIR, 'logs')

os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(LOG_DIR, exist_ok=True)


class Config:
    # Server
    HOST = '127.0.0.1'  # NEVER change to 0.0.0.0
    PORT = int(os.environ.get('EDR_PORT', 8743))

    # Security
    SECRET_KEY = os.environ.get('EDR_SECRET_KEY') or secrets.token_hex(32)
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Strict'
    SESSION_COOKIE_SECURE = False  # localhost HTTP is fine
    PERMANENT_SESSION_LIFETIME = 28800  # 8 hours

    # Database
    DB_PATH = os.path.join(DATA_DIR, 'edr.db')

    # Logging
    LOG_FILE = os.path.join(LOG_DIR, 'edr.log')
    LOG_LEVEL = os.environ.get('EDR_LOG_LEVEL', 'INFO')

    # Directories to watch for file changes (platform-aware)
    if platform.system() == 'Windows':
        WATCHED_PATHS = [
            os.environ.get('USERPROFILE', 'C:\\Users\\Default'),
            'C:\\Windows\\System32\\drivers\\etc',
            os.environ.get('APPDATA', ''),
            os.environ.get('TEMP', ''),
        ]
    else:
        WATCHED_PATHS = [
            '/etc',
            '/tmp',
            '/var/tmp',
            os.path.expanduser('~/.ssh'),
            os.path.expanduser('~/.bashrc'),
            os.path.expanduser('~/.bash_profile'),
        ]
    WATCHED_PATHS = [p for p in WATCHED_PATHS if p and os.path.exists(p)]

    # Monitor intervals (seconds)
    PROCESS_INTERVAL = 3
    NETWORK_INTERVAL = 5
    FILE_BATCH_INTERVAL = 2

    # File hashing: skip files larger than this (bytes)
    MAX_HASH_FILE_SIZE = 10 * 1024 * 1024  # 10 MB

    # Rate limiting
    LOGIN_RATE_LIMIT = '10 per minute'

    # CORS - deny all external origins
    CORS_ORIGINS = []
