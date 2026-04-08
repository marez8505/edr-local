"""
EDR Local - Authentication Manager
Handles bcrypt password hashing and verification.
"""

import logging
import bcrypt

logger = logging.getLogger(__name__)


class AuthManager:
    """Manages local password authentication using bcrypt."""

    def __init__(self, db):
        self.db = db

    def is_configured(self) -> bool:
        """Return True if a password has been set."""
        return self.db.is_auth_configured()

    def set_password(self, plaintext: str) -> bool:
        """Hash plaintext with bcrypt and store in DB. Returns True on success."""
        if not plaintext or len(plaintext) < 8:
            logger.warning("Attempted to set password shorter than 8 characters")
            return False
        try:
            hashed = bcrypt.hashpw(plaintext.encode('utf-8'), bcrypt.gensalt(rounds=12))
            self.db.set_auth(hashed.decode('utf-8'))
            logger.info("Password set/updated successfully")
            return True
        except Exception as e:
            logger.error("Failed to set password: %s", e)
            return False

    def verify_password(self, plaintext: str) -> bool:
        """Verify plaintext against stored bcrypt hash. Returns True if correct."""
        if not plaintext:
            return False
        auth = self.db.get_auth()
        if not auth:
            logger.warning("verify_password called but no auth configured")
            return False
        try:
            stored_hash = auth['password_hash'].encode('utf-8')
            return bcrypt.checkpw(plaintext.encode('utf-8'), stored_hash)
        except Exception as e:
            logger.error("Password verification error: %s", e)
            return False
