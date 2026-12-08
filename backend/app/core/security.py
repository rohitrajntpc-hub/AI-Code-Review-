import hashlib
import time
from datetime import timedelta
from threading import Lock
from uuid import uuid4

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import HTTPException

from app.core.config import Settings
from app.models.db import utc_now

hasher = PasswordHasher(time_cost=3, memory_cost=32768, parallelism=2)
DUMMY_HASH = hasher.hash("fixed timing equalization input")
ISSUER = "ai-code-reviewer"


def verify_password(encoded: str, password: str) -> bool:
    try:
        return hasher.verify(encoded, password)
    except (VerificationError, InvalidHashError):
        return False


def issue(settings: Settings, user_id: str, kind: str, lifetime: timedelta) -> tuple[str, int]:
    expires = int((utc_now() + lifetime).timestamp())
    claims = {"sub": user_id, "kind": kind, "jti": uuid4().hex, "iss": ISSUER, "exp": expires}
    return jwt.encode(claims, settings.jwt_secret_key.get_secret_value(), algorithm="HS256"), expires


def subject(settings: Settings, token: str, kind: str) -> str:
    try:
        claims = jwt.decode(
            token,
            settings.jwt_secret_key.get_secret_value(),
            issuer=ISSUER,
            algorithms=["HS256"],
            options={"require": ["sub", "kind", "jti", "iss", "exp"]},
        )
    except jwt.InvalidTokenError:
        raise HTTPException(401, "Invalid or expired session") from None
    if claims["kind"] != kind:
        raise HTTPException(401, "Invalid or expired session")
    return claims["sub"]


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class RateLimiter:
    """An in-process rolling window for the single API worker."""

    def __init__(self):
        self.events: dict[tuple[str, str], list[float]] = {}
        self.lock = Lock()
        self.last_cleanup = 0.0

    def check(self, bucket: str, identifier: str, limit: int) -> None:
        with self.lock:
            now = time.monotonic()
            cutoff = now - 60
            if now - self.last_cleanup >= 60:
                self.events = {
                    key: values for key, values in self.events.items() if values[-1] > cutoff
                }
                self.last_cleanup = now
            key = (bucket, identifier)
            events = [stamp for stamp in self.events.get(key, []) if stamp > cutoff]
            if len(events) >= limit or (key not in self.events and len(self.events) >= 20_000):
                raise HTTPException(429, "Too many requests. Try again shortly.", {"Retry-After": "60"})
            self.events[key] = [*events, now]
