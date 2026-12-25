"""Production JWT & API-Key Authentication Layer for Kavach AI v2.

Controlled by environment variables:
  KAVACH_REQUIRE_AUTH=true|false   (default: false for seamless local dev/tests)
  KAVACH_ADMIN_USER=admin
  KAVACH_ADMIN_PASSWORD=kavach-soc-admin
  KAVACH_JWT_SECRET=<random-secret>
  KAVACH_API_KEY=<agent-sensor-key>
"""

import hmac
import os
import time
from typing import Optional

import jwt
from fastapi import Header, HTTPException

JWT_ALGO = "HS256"
TOKEN_TTL_SECONDS = int(os.getenv("KAVACH_TOKEN_TTL_SECONDS", "43200"))


def auth_required() -> bool:
    return os.getenv("KAVACH_REQUIRE_AUTH", "false").strip().lower() in {"1", "true", "yes"}


def _jwt_secret() -> str:
    return os.getenv("KAVACH_JWT_SECRET", "kavach-ai-v2-dev-secret-change-in-prod")


def _admin_user() -> str:
    return os.getenv("KAVACH_ADMIN_USER", "admin")


def _admin_password() -> str:
    return os.getenv("KAVACH_ADMIN_PASSWORD", "kavach-soc-admin")


def _sensor_api_key() -> str:
    return os.getenv("KAVACH_API_KEY", "kavach-sensor-dev-key")


def authenticate_user(username: str, password: str) -> Optional[dict]:
    user_ok = hmac.compare_digest(username.strip(), _admin_user())
    pass_ok = hmac.compare_digest(password, _admin_password())
    if not (user_ok and pass_ok):
        return None

    now = int(time.time())
    payload = {
        "sub": username.strip(),
        "role": "soc_admin",
        "iat": now,
        "exp": now + TOKEN_TTL_SECONDS,
    }
    token = jwt.encode(payload, _jwt_secret(), algorithm=JWT_ALGO)
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": TOKEN_TTL_SECONDS,
        "user": {"username": username.strip(), "role": "soc_admin"},
    }


def verify_jwt_token(token: str) -> dict:
    try:
        return jwt.decode(token, _jwt_secret(), algorithms=[JWT_ALGO])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Session token expired. Please sign in again.")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid authentication token.")


def require_soc_auth(
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
) -> dict:
    """Dependency protecting admin/write endpoints when KAVACH_REQUIRE_AUTH=true."""
    if not auth_required():
        return {"sub": "local-operator", "role": "soc_admin", "auth_enforced": False}

    if x_api_key and hmac.compare_digest(x_api_key, _sensor_api_key()):
        return {"sub": "edge-sensor", "role": "sensor", "auth_enforced": True}

    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1].strip()
        claims = verify_jwt_token(token)
        return {**claims, "auth_enforced": True}

    raise HTTPException(
        status_code=401,
        detail="Authentication required. Provide Bearer JWT token or X-API-Key header.",
    )
