"""Password hashing (scrypt) and RFC 7519 HS256 JWT helpers."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import time
from typing import Any

from app.core.config import Settings, get_settings

logger = logging.getLogger(__name__)
_EPHEMERAL_SECRET: str | None = None


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def _get_jwt_secret(settings: Settings | None = None) -> bytes:
    global _EPHEMERAL_SECRET
    cfg = settings or get_settings()
    if cfg.jwt_secret is not None:
        raw = cfg.jwt_secret.get_secret_value().strip()
        if raw:
            return raw.encode("utf-8")
    if _EPHEMERAL_SECRET is None:
        logger.warning("JWT_SECRET is not set; using an ephemeral per-process secret for local dev")
        _EPHEMERAL_SECRET = secrets.token_hex(32)
    return _EPHEMERAL_SECRET.encode("utf-8")


def hash_password(password: str) -> str:
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters")
    salt = os.urandom(16)
    n, r, p = 2**14, 8, 1
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=32)
    return f"scrypt${n}${r}${p}${_b64url_encode(salt)}${_b64url_encode(derived)}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        scheme, n_s, r_s, p_s, salt_b64, hash_b64 = stored_hash.split("$", 5)
        if scheme != "scrypt":
            return False
        salt = _b64url_decode(salt_b64)
        expected = _b64url_decode(hash_b64)
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n_s),
            r=int(r_s),
            p=int(p_s),
            dklen=len(expected),
        )
        return hmac.compare_digest(derived, expected)
    except Exception:  # noqa: BLE001
        return False


def create_access_token(
    *,
    subject: str,
    username: str,
    role: str,
    settings: Settings | None = None,
) -> str:
    cfg = settings or get_settings()
    now = int(time.time())
    exp = now + max(1, cfg.jwt_expire_minutes) * 60
    header = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
    payload = _b64url_encode(
        json.dumps(
            {"sub": subject, "username": username, "role": role, "iat": now, "exp": exp},
            separators=(",", ":"),
        ).encode("utf-8")
    )
    signing_input = f"{header}.{payload}".encode("ascii")
    sig = hmac.new(_get_jwt_secret(cfg), signing_input, hashlib.sha256).digest()
    return f"{header}.{payload}.{_b64url_encode(sig)}"


def decode_access_token(token: str, *, settings: Settings | None = None) -> dict[str, Any]:
    cfg = settings or get_settings()
    try:
        header_b64, payload_b64, sig_b64 = token.split(".", 2)
    except ValueError as exc:
        raise ValueError("Malformed JWT token") from exc

    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = hmac.new(_get_jwt_secret(cfg), signing_input, hashlib.sha256).digest()
    actual_sig = _b64url_decode(sig_b64)
    if not hmac.compare_digest(expected_sig, actual_sig):
        raise ValueError("Invalid JWT signature")

    payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    exp = payload.get("exp")
    if exp is None or int(time.time()) >= int(exp):
        raise ValueError("JWT token expired")
    return payload
