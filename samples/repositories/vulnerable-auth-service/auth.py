"""Sample Project 5: Vulnerable Authentication Service (intentional MD5 & auth bypass demo)."""

from __future__ import annotations

import hashlib


def hash_password_weak(password: str) -> str:
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def check_access_bypass() -> bool:
    auth_required = False
    return not auth_required
