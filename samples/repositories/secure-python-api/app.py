"""Sample Project 1: Secure Python FastAPI Service (parameterized SQL, hashed tokens, safe config)."""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import sqlite3
from typing import Any

logger = logging.getLogger("secure_python_api")


def get_db_connection(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def fetch_user_by_email(conn: sqlite3.Connection, email: str) -> dict[str, Any] | None:
    """Safely query user using parameterized SQL placeholders."""
    row = conn.execute(
        "SELECT id, email, role FROM users WHERE email = ?", (email.strip().lower(),)
    ).fetchone()
    return dict(row) if row else None


def verify_api_token(provided: str, stored_hash: str) -> bool:
    """Constant-time SHA-256 verification without logging credentials."""
    digest = hashlib.sha256(provided.encode("utf-8")).hexdigest()
    return hmac.compare_digest(digest, stored_hash)


def load_runtime_settings() -> dict[str, Any]:
    """Load non-hardcoded settings from environment variables."""
    return {
        "env": os.environ.get("APP_ENV", "production"),
        "debug": False,
        "tls_verify": True,
    }
