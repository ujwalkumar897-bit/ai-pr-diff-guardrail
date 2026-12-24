"""Sample Project 2: Deliberately Vulnerable Python API (controlled educational/demo fixtures).

NOTE: All credentials and payloads below are strictly synthetic and non-functional.
"""

from __future__ import annotations

import pickle
import sqlite3
import subprocess
from pathlib import Path
from typing import Any

# Intentional hardcoded synthetic credential fixture
DEMO_API_KEY = "sk_test_synthetic_demo_key_000000"


def search_orders_unsafe(conn: sqlite3.Connection, customer_id: str) -> list[Any]:
    # Intentional SQL injection fixture
    return conn.execute(f"SELECT * FROM orders WHERE customer_id = '{customer_id}'").fetchall()


def export_archive_unsafe(folder_name: str) -> None:
    # Intentional command injection / shell=True fixture
    subprocess.run(f"tar -cf backup.tar {folder_name}", shell=True, check=False)


def read_template_unsafe(user_input: str) -> str:
    # Intentional path traversal fixture
    return Path(f"../templates/{user_input}").read_text(encoding="utf-8")


def deserialize_session_unsafe(raw_bytes: bytes) -> Any:
    # Intentional unsafe deserialization fixture
    return pickle.loads(raw_bytes)


def login_unsafe(auth_required: bool = False) -> bool:
    # Intentional weak auth check fixture
    auth_required = False
    return not auth_required
