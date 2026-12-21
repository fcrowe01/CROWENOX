"""SQLite authentication, sessions, roles, and in-memory login rate limiting for CROWENOX."""
from collections import deque
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import secrets
import sqlite3
import threading
import time

import bcrypt

DB_PATH = Path(os.getenv("CROWENOX_DB_PATH", "crowenox.db"))
SESSION_COOKIE_NAME = "crowenox_session"
SESSION_TTL_SECONDS = 24 * 60 * 60  # 24 hours

DEFAULT_ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "CROWE")
DEFAULT_ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD")

RATE_LIMIT_MAX_ATTEMPTS = 5
RATE_LIMIT_WINDOW_SECONDS = 60.0

_rate_lock = threading.Lock()
_failed_logins: dict[str, deque[float]] = {}


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _connect(db_path: Path | None = None) -> sqlite3.Connection:
    path = db_path or DB_PATH
    conn = sqlite3.connect(str(path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except ValueError:
        return False


def init_db(db_path: Path | None = None) -> None:
    admin_password = os.getenv("ADMIN_PASSWORD")
    if not admin_password or not admin_password.strip():
        raise RuntimeError("ADMIN_PASSWORD environment variable is required")

    with _connect(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                email TEXT UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin', 'user')),
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                expires_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            """
        )
        row = conn.execute("SELECT id FROM users WHERE username = ?", (DEFAULT_ADMIN_USERNAME,)).fetchone()
        if row is None:
            conn.execute(
                "INSERT INTO users (username, email, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)",
                (
                    DEFAULT_ADMIN_USERNAME,
                    None,
                    hash_password(admin_password),
                    "admin",
                    _utc_now().isoformat(),
                ),
            )
        from loganalyzer.soc_suite import init_soc_tables

        init_soc_tables(conn)
        conn.commit()


def create_user(username: str, password: str, email: str | None = None, db_path: Path | None = None) -> dict:
    clean_username = username.strip()
    if not clean_username:
        raise ValueError("Username is required")
    if any(c.isupper() for c in clean_username):
        raise ValueError("Username must be in lowercase")
    if any(c.isspace() for c in clean_username):
        raise ValueError("Username cannot contain whitespace")
    if not password:
        raise ValueError("Password is required")

    clean_email = email.strip().lower() if email and email.strip() else None

    with _connect(db_path) as conn:
        existing = conn.execute(
            "SELECT id FROM users WHERE LOWER(username) = LOWER(?)", (clean_username,)
        ).fetchone()
        if existing is not None:
            raise LookupError("Username already exists")
        if clean_email is not None:
            existing_email = conn.execute(
                "SELECT id FROM users WHERE LOWER(email) = LOWER(?)", (clean_email,)
            ).fetchone()
            if existing_email is not None:
                raise LookupError("Email already exists")

        created_at = _utc_now().isoformat()
        cur = conn.execute(
            "INSERT INTO users (username, email, password_hash, role, created_at) VALUES (?, ?, ?, 'user', ?)",
            (clean_username, clean_email, hash_password(password), created_at),
        )
        conn.commit()
        return {
            "id": cur.lastrowid,
            "username": clean_username,
            "email": clean_email,
            "role": "user",
            "created_at": created_at,
        }


def authenticate_user(username: str, password: str, db_path: Path | None = None) -> dict | None:
    clean_username = username.strip()
    if not clean_username or not password:
        return None
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT id, username, email, password_hash, role, created_at FROM users WHERE username = ?",
            (clean_username,),
        ).fetchone()
    if row is None or not verify_password(password, row["password_hash"]):
        return None
    return {
        "id": row["id"],
        "username": row["username"],
        "email": row["email"],
        "role": row["role"],
        "created_at": row["created_at"],
    }


def create_session(user_id: int, db_path: Path | None = None) -> tuple[str, datetime]:
    token = secrets.token_urlsafe(32)
    expires_at = _utc_now() + timedelta(seconds=SESSION_TTL_SECONDS)
    with _connect(db_path) as conn:
        conn.execute(
            "INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)",
            (token, user_id, expires_at.isoformat()),
        )
        conn.commit()
    return token, expires_at


def get_session_user(token: str | None, db_path: Path | None = None) -> dict | None:
    if not token:
        return None
    with _connect(db_path) as conn:
        row = conn.execute(
            """
            SELECT u.id, u.username, u.email, u.role, u.created_at, s.expires_at
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token = ?
            """,
            (token,),
        ).fetchone()
        if row is None:
            return None
        expires_at = datetime.fromisoformat(row["expires_at"])
        if expires_at <= _utc_now():
            conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
            conn.commit()
            return None
    return {
        "id": row["id"],
        "username": row["username"],
        "email": row["email"],
        "role": row["role"],
        "created_at": row["created_at"],
    }


def delete_session(token: str | None, db_path: Path | None = None) -> None:
    if not token:
        return
    with _connect(db_path) as conn:
        conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
        conn.commit()


def list_users(db_path: Path | None = None) -> list[dict]:
    with _connect(db_path) as conn:
        rows = conn.execute(
            "SELECT id, username, email, role, created_at FROM users ORDER BY id ASC"
        ).fetchall()
    return [
        {
            "id": r["id"],
            "username": r["username"],
            "email": r["email"],
            "role": r["role"],
            "created_at": r["created_at"],
        }
        for r in rows
    ]


def delete_user(user_id: int, db_path: Path | None = None) -> bool:
    with _connect(db_path) as conn:
        cur = conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        conn.commit()
        return cur.rowcount > 0


def toggle_user_role(user_id: int, db_path: Path | None = None) -> dict | None:
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT id, username, email, role, created_at FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        if row is None:
            return None
        new_role = "user" if row["role"] == "admin" else "admin"
        conn.execute("UPDATE users SET role = ? WHERE id = ?", (new_role, user_id))
        conn.commit()
        return {
            "id": row["id"],
            "username": row["username"],
            "email": row["email"],
            "role": new_role,
            "created_at": row["created_at"],
        }


def change_password(
    user_id: int,
    current_password: str,
    new_password: str,
    db_path: Path | None = None,
) -> None:
    if not current_password or not new_password:
        raise ValueError("Current and new passwords are required")
    if len(new_password) < 6:
        raise ValueError("New password must be at least 6 characters long")
    if current_password == new_password:
        raise ValueError("New password must be different from the current password")
    with _connect(db_path) as conn:
        row = conn.execute("SELECT password_hash FROM users WHERE id = ?", (user_id,)).fetchone()
        if row is None or not verify_password(current_password, row["password_hash"]):
            raise PermissionError("Current password is incorrect")
        conn.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (hash_password(new_password), user_id),
        )
        conn.commit()


def is_rate_limited(client_ip: str) -> bool:
    now = time.monotonic()
    cutoff = now - RATE_LIMIT_WINDOW_SECONDS
    with _rate_lock:
        attempts = _failed_logins.get(client_ip)
        if not attempts:
            return False
        while attempts and attempts[0] < cutoff:
            attempts.popleft()
        return len(attempts) >= RATE_LIMIT_MAX_ATTEMPTS


def record_failed_login(client_ip: str) -> None:
    now = time.monotonic()
    cutoff = now - RATE_LIMIT_WINDOW_SECONDS
    with _rate_lock:
        attempts = _failed_logins.setdefault(client_ip, deque())
        while attempts and attempts[0] < cutoff:
            attempts.popleft()
        attempts.append(now)


def clear_failed_logins(client_ip: str) -> None:
    with _rate_lock:
        _failed_logins.pop(client_ip, None)


def reset_rate_limiter() -> None:
    with _rate_lock:
        _failed_logins.clear()
