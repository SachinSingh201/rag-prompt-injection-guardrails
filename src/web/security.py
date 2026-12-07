"""Security helpers: PBKDF2 password hashing, signed sessions, SQLite audit store, rate limiting, and headers."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import sqlite3
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware

_CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'; "
    "form-action 'self'"
)


def sanitize_text(value: str, max_len: int = 400) -> str:
    """Strip unsafe control characters and cap input length."""
    return _CTRL_CHARS_RE.sub("", value).strip()[:max_len]


def hash_password(password: str, salt: bytes | None = None) -> str:
    """Hash password with PBKDF2-HMAC-SHA256 and random 16-byte salt."""
    used_salt = salt if salt is not None else os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), used_salt, 210_000)
    return f"pbkdf2_sha256${base64.b64encode(used_salt).decode('ascii')}${base64.b64encode(digest).decode('ascii')}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Constant-time PBKDF2 password verification."""
    try:
        scheme, salt_b64, digest_b64 = stored_hash.split("$", 2)
        if scheme != "pbkdf2_sha256":
            return False
        salt = base64.b64decode(salt_b64.encode("ascii"))
        expected = base64.b64decode(digest_b64.encode("ascii"))
    except Exception:
        return False
    candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 210_000)
    return hmac.compare_digest(candidate, expected)


def create_session_token(email: str, role: str, secret: str, ttl_seconds: int = 3600 * 8) -> str:
    """Create an HMAC-SHA256 signed session token."""
    payload = {"email": email, "role": role, "exp": int(time.time()) + ttl_seconds}
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64_payload = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(secret.encode("utf-8"), b64_payload.encode("ascii"), hashlib.sha256).digest()
    b64_sig = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
    return f"{b64_payload}.{b64_sig}"


def verify_session_token(token: str, secret: str) -> dict[str, object] | None:
    """Verify HMAC signature and expiry."""
    try:
        b64_payload, b64_sig = token.split(".", 1)
        expected_sig = hmac.new(secret.encode("utf-8"), b64_payload.encode("ascii"), hashlib.sha256).digest()
        expected_b64 = base64.urlsafe_b64encode(expected_sig).decode("ascii").rstrip("=")
        if not hmac.compare_digest(b64_sig, expected_b64):
            return None
        padded = b64_payload + "=" * (-len(b64_payload) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        return payload
    except Exception:
        return None


@dataclass(frozen=True)
class AuthUser:
    """Authenticated principal."""

    email: str
    role: str
    display_name: str
    demo_role_id: str


class SecurityDatabase:
    """Parameterized SQLite store for demo auth and security event telemetry."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    email TEXT UNIQUE NOT NULL,
                    display_name TEXT NOT NULL,
                    role TEXT NOT NULL,
                    demo_role_id TEXT NOT NULL,
                    password_hash TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS security_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at REAL NOT NULL,
                    user_email TEXT NOT NULL,
                    demo_role_id TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    query TEXT NOT NULL,
                    blocked_by TEXT,
                    quarantined_count INTEGER NOT NULL
                )
                """
            )

    def seed_demo_users(self, customer_password: str, admin_password: str) -> None:
        """Upsert demo accounts with salted PBKDF2 hashes."""
        accounts = [
            ("customer@zonmart.example", "Aarav Mehta (Standard Customer)", "customer", "customer_standard", customer_password),
            ("prime@zonmart.example", "Priya Nair (Prime Member)", "customer", "customer_prime", customer_password),
            ("admin@zonmart.example", "Security Operations Admin", "admin", "customer_standard", admin_password),
        ]
        with self._connect() as conn:
            for email, name, role, demo_role_id, pwd in accounts:
                row = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
                pwd_hash = hash_password(pwd)
                if row is None:
                    conn.execute(
                        "INSERT INTO users (email, display_name, role, demo_role_id, password_hash) VALUES (?, ?, ?, ?, ?)",
                        (email, name, role, demo_role_id, pwd_hash),
                    )
                else:
                    conn.execute(
                        "UPDATE users SET display_name = ?, role = ?, demo_role_id = ?, password_hash = ? WHERE email = ?",
                        (name, role, demo_role_id, pwd_hash, email),
                    )

    def authenticate(self, email: str, password: str) -> AuthUser | None:
        """Verify credentials safely."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT email, display_name, role, demo_role_id, password_hash FROM users WHERE email = ?",
                (email.strip().lower(),),
            ).fetchone()
        if row is None or not verify_password(password, str(row["password_hash"])):
            return None
        return AuthUser(
            email=str(row["email"]),
            role=str(row["role"]),
            display_name=str(row["display_name"]),
            demo_role_id=str(row["demo_role_id"]),
        )

    def get_user(self, email: str) -> AuthUser | None:
        """Lookup user without exposing password hash."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT email, display_name, role, demo_role_id FROM users WHERE email = ?",
                (email.strip().lower(),),
            ).fetchone()
        if row is None:
            return None
        return AuthUser(
            email=str(row["email"]),
            role=str(row["role"]),
            display_name=str(row["display_name"]),
            demo_role_id=str(row["demo_role_id"]),
        )

    def log_event(
        self,
        *,
        user_email: str,
        demo_role_id: str,
        mode: str,
        query: str,
        blocked_by: str | None,
        quarantined_count: int,
    ) -> None:
        """Store security telemetry with parameterized SQL."""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO security_events (created_at, user_email, demo_role_id, mode, query, blocked_by, quarantined_count)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (time.time(), user_email, demo_role_id, mode, query, blocked_by, quarantined_count),
            )

    def recent_events(self, limit: int = 30) -> list[dict[str, object]]:
        """Read recent security events."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, created_at, user_email, demo_role_id, mode, query, blocked_by, quarantined_count FROM security_events ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]


class SlidingWindowRateLimiter:
    """In-memory sliding-window per-IP rate limiter."""

    def __init__(self, max_requests: int = 30, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str) -> tuple[bool, int]:
        now = time.time()
        q = self._hits[key]
        cutoff = now - self.window_seconds
        while q and q[0] < cutoff:
            q.popleft()
        if len(q) >= self.max_requests:
            return False, max(1, int(self.window_seconds - (now - q[0])))
        q.append(now)
        return True, 0


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach security headers and enforce per-IP rate limiting."""

    def __init__(self, app, *, api_limiter: SlidingWindowRateLimiter, login_limiter: SlidingWindowRateLimiter) -> None:  # type: ignore[no-untyped-def]
        super().__init__(app)
        self.api_limiter = api_limiter
        self.login_limiter = login_limiter

    async def dispatch(self, request: Request, call_next: Callable) -> Response:  # type: ignore[type-arg]
        client_ip = request.client.host if request.client else "unknown"
        path = request.url.path

        if path == "/api/auth/login" and request.method == "POST":
            allowed, retry = self.login_limiter.check(f"login:{client_ip}")
            if not allowed:
                return Response(
                    content=json.dumps({"detail": "Too many login attempts. Please retry later."}),
                    status_code=429,
                    media_type="application/json",
                    headers={"Retry-After": str(retry)},
                )
        elif path.startswith("/api/"):
            allowed, retry = self.api_limiter.check(f"api:{client_ip}")
            if not allowed:
                return Response(
                    content=json.dumps({"detail": "Rate limit exceeded. Please wait before retrying."}),
                    status_code=429,
                    media_type="application/json",
                    headers={"Retry-After": str(retry)},
                )

        response = await call_next(request)
        response.headers["Content-Security-Policy"] = CSP_HEADER
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response
