import hashlib, json, time, jwt, secrets
from typing import Any
from uuid import uuid4
from fastapi import HTTPException, Request, Security, status, WebSocket
from app.log import logger
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwcrypto import jwk, jwe
from jwcrypto.common import base64url_encode
from .config import settings
from . import _redis
from .bans import is_banned
import traceback
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
import base64
from functools import lru_cache
from pathlib import Path


import base64
import hashlib
import json
import secrets
import time
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any
from uuid import uuid4

from jwcrypto import jwe, jwk
from jwcrypto.common import base64url_encode
import jwt



def _b64u_decode(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))




def verify_passport(passport: str) -> dict:
    """Returns the payload if valid, otherwise raises ValueError."""
    try:
        payload_part, sig_part = passport.split(".")
        payload_bytes = _b64u_decode(payload_part)
        signature = bytes.fromhex(sig_part)
        load_null_service_public_key().verify(signature, payload_bytes)
        payload = json.loads(payload_bytes)
    except (AttributeError, ValueError, InvalidSignature):
        raise ValueError("invalid passport")

    if payload.get("typ") != "passport" or payload.get("v") != 1:
        raise ValueError("invalid passport")
    exp = payload.get("exp")
    if not isinstance(exp, (int, float)):
        raise ValueError("invalid passport")
    if exp < datetime.now(timezone.utc).timestamp():
        raise ValueError("passport expired")
    if not payload.get("sub") or not payload.get("pub"):
        raise ValueError("invalid passport")

    return payload


bearer_scheme = HTTPBearer(auto_error=False)

REFRESH_TTL_SECONDS = 24 * 60 * 60          # refresh lifetime
BLOCKLIST_TTL_SECONDS = 30 * 24 * 60 * 60   # passport jti block lifetime


SERVER_KEY_DIR = Path(__file__).resolve().parent.parent.parent
SERVER_PRIVATE_KEY_FILE = SERVER_KEY_DIR / "server_private_key.pem"
SERVER_PUBLIC_KEY_FILE = SERVER_KEY_DIR / "server_public_key.pem"
NULL_SERVICE_PUBLIC_KEY_FILE = SERVER_KEY_DIR / "null_service_public_key.pem"


def _server_key_bytes(env_value: str, pem_path: Path, what: str) -> bytes:
    """PEM bytes for the server's Ed25519 key.

    Deployment passes the key base64 encoded in the environment. Locally we
    fall back to the .pem next to the repo, so signing works without having to
    copy the key into .env by hand.
    """
    if env_value:
        return base64.b64decode(env_value)
    if not pem_path.exists():
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Server {what} is not configured (set the env var or provide {pem_path.name})",
        )
    return pem_path.read_bytes()


@lru_cache(maxsize=1)
def load_private_key():
    return serialization.load_pem_private_key(
        _server_key_bytes(settings.server_private_key, SERVER_PRIVATE_KEY_FILE,
                          "private key"),
        password=None,
    )


@lru_cache(maxsize=1)
def load_public_key():
    return serialization.load_pem_public_key(
        _server_key_bytes(settings.server_public_key, SERVER_PUBLIC_KEY_FILE,
                          "public key")
    )


@lru_cache(maxsize=1)
def load_null_service_public_key():
    return serialization.load_pem_public_key(
        _server_key_bytes(
            settings.null_service_public_key,
            NULL_SERVICE_PUBLIC_KEY_FILE,
            "Null Service public key",
        )
    )


def sign_user_id(user_id):
    """Sign a user_id string with the server's private key."""
    if isinstance(user_id, str):
        user_id = user_id.encode("utf-8")
    signature = load_private_key().sign(user_id)
    return signature.hex()

def _get_jws_secret() -> str:
    if not settings.jwe_secret:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="JWS secret is not configured",
        )
    return settings.jwe_secret


def _refresh_key(refresh_id: str) -> str:
    return f"refresh:{refresh_id}"


def _blocked_jti_key(jti: str) -> str:
    return f"blocked_jti:{jti}"


async def _ensure_session_not_blocked(payload: dict[str, Any]) -> None:
    jti = payload.get("jti")
    if jti and await _redis.get(_blocked_jti_key(jti)):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session revoked",
        )


async def _decode_jws(token: str) -> dict[str, Any]:
    secret = _get_jws_secret()
    try:
        return jwt.decode(token, secret, algorithms=["HS256"])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")


# ---------------------------------------------------------------------------
# Access tokens
# ---------------------------------------------------------------------------

def create_access_token(
    user_id: str,
    jti: str | None = None,
    expires_minutes: int | None = None,
) -> str:
    exp_minutes = expires_minutes if expires_minutes is not None else settings.jwe_exp_minutes
    secret = _get_jws_secret()
    payload: dict[str, Any] = {
        "sub": user_id,
        "jti": jti or str(uuid4()),
        "iat": int(time.time()),
        "exp": int(time.time()) + (exp_minutes * 60),
        "type": "access",
    }
    return jwt.encode(payload, secret, algorithm="HS256")


async def verify_access_token(token: str) -> dict[str, Any]:
    payload = await _decode_jws(token)
    if payload.get("type") != "access":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token type")
    if not payload.get("sub") or not payload.get("jti"):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token subject missing")
    await _ensure_session_not_blocked(payload)
    if await is_banned(payload["sub"]):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account banned")
    return payload


async def require_jwe_auth(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Security(bearer_scheme),
) -> dict[str, Any]:
    if not credentials or not credentials.credentials:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing bearer token")
    token = credentials.credentials.strip()
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing bearer token")
    payload = await verify_access_token(token)
    request.state.user_id = payload.get("sub")
    return payload


def identify_token_sub(token: str | None) -> str | None:
    """Best-effort subject extraction for rate-limit keying.

    The limiter middleware runs before the route's auth dependency, so it
    decodes the bearer token itself to key per-account budgets. The signature
    IS verified (a forged sub must not consume someone else's budget);
    expiry is NOT (an expired token still identifies the same account, so
    its budget must not reset). Never raises: any failure means "unknown",
    and the limiter falls back to IP+UA keying.
    """
    if not token:
        return None
    try:
        payload = jwt.decode(
            token.strip(),
            _get_jws_secret(),
            algorithms=["HS256"],
            options={"verify_exp": False},
        )
    except Exception:
        # Includes HTTPException when the secret is unconfigured: the limiter
        # must degrade to IP keying, not turn every request into a 500.
        return None
    sub = payload.get("sub")
    return sub if sub else None


async def verify_user_or_admin_token(token: str) -> dict[str, Any]:
    """Accept either an access token or an admin token, nothing else."""
    payload = await _decode_jws(token)
    token_type = payload.get("type")
    if token_type not in ("access", "admin"):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token type")
    if not payload.get("sub"):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token subject missing")
    # Admin tokens carry no jti and are not part of a revocable session, so
    # the blocklist check only applies to access tokens.
    if token_type == "access":
        if not payload.get("jti"):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token subject missing")
        await _ensure_session_not_blocked(payload)
        if await is_banned(payload["sub"]):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account banned")
    return payload


async def require_user_or_admin_auth(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Security(bearer_scheme),
) -> dict[str, Any]:
    if not credentials or not credentials.credentials:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing bearer token")
    token = credentials.credentials.strip()
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing bearer token")
    payload = await verify_user_or_admin_token(token)
    request.state.user_id = payload.get("sub")
    return payload


# ---------------------------------------------------------------------------
# Admin access tokens
# ---------------------------------------------------------------------------

def create_admin_token(
    admin_username: str,
    expires_minutes: int | None = None,
) -> str:
    exp_minutes = expires_minutes if expires_minutes is not None else settings.jwe_exp_minutes
    secret = _get_jws_secret()
    payload: dict[str, Any] = {
        "sub": admin_username,
        "iat": int(time.time()),
        "exp": int(time.time()) + (exp_minutes * 60),
        "type": "admin",
    }
    return jwt.encode(payload, secret, algorithm="HS256")


async def require_admin_auth(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Security(bearer_scheme),
) -> dict[str, Any]:
    if not credentials or not credentials.credentials:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing bearer token")
    token = credentials.credentials.strip()
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing bearer token")

    payload = await _decode_jws(token)
    if payload.get("type") != "admin":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token type")
    if not payload.get("sub"):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token subject missing")

    request.state.user_id = payload.get("sub")
    return payload




# ---------------------------------------------------------------------------
# Refresh tokens + session store (B: rotation with reuse detection)
# ---------------------------------------------------------------------------

def create_refresh_token(
    user_id: str,
    jti: str | None = None,
    refresh_id: str | None = None,
    expires_minutes: int | None = None,
    session_type: str = "access",
) -> str:
    """Mint a refresh token.

    jti is the *session* id: pass the same one the access token carries so a
    single revoke (see revoke_session) kills the whole session, and so the
    reuse check in rotate_refresh_token has something to match on.
    refresh_id identifies this specific token's row in Redis, which is what
    rotation consumes and reuse detection looks for.
    session_type records what kind of session this refresh belongs to
    ("access" for users, "admin" for admins) so rotation mints a matching
    access token.
    """
    exp_minutes = expires_minutes if expires_minutes is not None else REFRESH_TTL_SECONDS // 60
    secret = _get_jws_secret()
    payload: dict[str, Any] = {
        "sub": user_id,
        "jti": jti or str(uuid4()),
        "rid": refresh_id or secrets.token_urlsafe(32),
        "iat": int(time.time()),
        "exp": int(time.time()) + (exp_minutes * 60),
        "type": "refresh_token",
        "stype": session_type,
    }
    return jwt.encode(payload, secret, algorithm="HS256")


async def issue_session(
    user_id: str,
    jti: str | None = None,
    access_expires_minutes: int | None = None,
    refresh_expires_minutes: int | None = None,
    session_type: str = "access",
) -> dict[str, str]:
    """
    Call this once a caller has been proven to own [user_id] (password, passport
    or invitation). Mints the access+refresh pair and writes the refresh row so
    rotation and reuse detection have something to work with.

    session_type selects the kind of access token: "access" for users,
    "admin" for the admin console. The refresh token carries it (claim
    `stype`) so rotate_refresh_token reissues the same kind.

    Returns the pair plus the session jti they share.
    """
    session_jti = jti or str(uuid4())
    refresh_id = secrets.token_urlsafe(32)
    refresh_ttl = (
        refresh_expires_minutes * 60
        if refresh_expires_minutes is not None
        else REFRESH_TTL_SECONDS
    )
    refresh_exp = int(time.time()) + refresh_ttl

    await _redis.set(
        _refresh_key(refresh_id),
        json.dumps({"sub": user_id, "jti": session_jti, "exp": refresh_exp, "ttl": refresh_ttl}),
        ex=refresh_ttl,
    )

    # An admin session returns an admin-typed access token; regular users
    # keep the user-typed one.
    if session_type == "admin":
        access_token = create_admin_token(user_id, access_expires_minutes)
    else:
        access_token = create_access_token(
            user_id, session_jti, access_expires_minutes
        )

    return {
        "access_token": access_token,
        "refresh_token": create_refresh_token(
            user_id, session_jti, refresh_id, refresh_expires_minutes, session_type
        ),
        "jti": session_jti,
    }


async def verify_refresh_token(
    credentials: HTTPAuthorizationCredentials | None = Security(bearer_scheme),
) -> dict[str, Any]:
    """FastAPI dependency: returns the refresh payload. Does NOT rotate."""
    if not credentials or not credentials.credentials:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing bearer token")
    token = credentials.credentials.strip()
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing bearer token")

    payload = await _decode_jws(token)
    if payload.get("type") != "refresh_token":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token type")
    if not payload.get("sub") or not payload.get("rid") or not payload.get("jti"):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Malformed refresh token")
    await _ensure_session_not_blocked(payload)
    return payload


async def rotate_refresh_token(payload: dict[str, Any]) -> dict[str, str]:
    """
    Call this inside the refresh endpoint after verify_refresh_token.
    Returns a fresh access+refresh pair, or raises 401.
    """
    jti = payload["jti"]
    refresh_id = payload["rid"]

    # If the passport jti has been blocked (logout, re-login elsewhere), kill it.
    if await _redis.get(_blocked_jti_key(jti)):
        await _redis.delete(_refresh_key(refresh_id))
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session revoked")

    stored = await _redis.get(_refresh_key(refresh_id))
    if stored is None:
        # Refresh row gone: either already rotated or revoked. Treat as reuse.
        await _redis.set(_blocked_jti_key(jti), "1", ex=BLOCKLIST_TTL_SECONDS)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token reuse detected")

    # Carry the original refresh lifetime forward (7 days for users), otherwise
    # the rotated token falls back to REFRESH_TTL_SECONDS (24h).
    refresh_ttl_seconds = REFRESH_TTL_SECONDS
    try:
        refresh_ttl_seconds = int(json.loads(stored).get("ttl", refresh_ttl_seconds))
    except (TypeError, ValueError, AttributeError):
        pass

    await _redis.delete(_refresh_key(refresh_id))
    return await issue_session(
        payload["sub"],
        jti,
        refresh_expires_minutes=refresh_ttl_seconds // 60,
        session_type=payload.get("stype", "access"),
    )


async def revoke_session(payload: dict[str, Any]) -> None:
    """
    Logout: block the passport jti and drop the refresh row.
    Everything carrying this jti (access, refresh) dies within one access-TTL.
    """
    jti = payload.get("jti")
    refresh_id = payload.get("rid")
    if jti:
        await _redis.set(_blocked_jti_key(jti), "1", ex=BLOCKLIST_TTL_SECONDS)
    if refresh_id:
        await _redis.delete(_refresh_key(refresh_id))


# ---------------------------------------------------------------------------
# JWE + invitation
# ---------------------------------------------------------------------------

INVITATION_TTL_SECONDS = 20 * 60      # token lifetime
INVITATION_ROW_TTL_SECONDS = 30 * 60  # Redis row outlives the token slightly


def _invitation_row_key(user_id: str) -> str:
    return f"invitation:{user_id}"


async def _invitation_signed_token(user_id: str) -> str:
    """Sign a short-lived JWS carrying the invited user's future user_id.

    The id is minted here (not at invite time) so the inviter never chooses
    it, and the matching Redis row is what makes the token single-use.
    """
    if not settings.invitation_jws_key:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Invitation JWS key is not configured",
        )

    issued_at = int(time.time())
    payload: dict[str, Any] = {
        "user_id": user_id,
        "iat": issued_at,
        "exp": issued_at + INVITATION_TTL_SECONDS,
    }
    token = jwt.encode(payload, settings.invitation_jws_key, algorithm="HS256")
    await _redis.set(_invitation_row_key(user_id), user_id,
                      ex=INVITATION_ROW_TTL_SECONDS)
    return token


async def verify_invitation_token(
    token: HTTPAuthorizationCredentials | None = Security(bearer_scheme),
) -> str | None:
    """FastAPI dependency: the invited user_id, or None if not valid.

    Consumes the Redis row, so a token only ever creates one account.
    """
    if not settings.invitation_jws_key or not token or not token.credentials:
        return None

    try:
        payload = jwt.decode(token.credentials.strip(), settings.invitation_jws_key,
                             algorithms=["HS256"])
    except jwt.PyJWTError:
        return None

    user_id = payload.get("user_id")
    if not user_id:
        return None

    if await _redis.get(_invitation_row_key(user_id)) != user_id:
        return None

    await _redis.delete(_invitation_row_key(user_id))
    return user_id


# Salt version 2 stretches the password with PBKDF2 before it becomes the JWE
# key, so a stolen token cannot be brute-forced at SHA-256 speed. Version 1
# tokens (single unsalted SHA-256) remain decryptable for compatibility.
PBKDF2_ITERATIONS = 600_000
MAX_TOKEN_PASSWORD_LENGTH = 20


def _derive_encryption_key(password: str, salt: str, salt_version: int) -> jwk.JWK:
    if salt_version == 2:
        combined = f"{password}:{salt}".encode("utf-8")
        key_bytes = hashlib.pbkdf2_hmac(
            "sha256", combined, salt.encode("utf-8"), PBKDF2_ITERATIONS
        )
    else:
        # Legacy v1: one SHA-256 round, kept only to decrypt tokens issued
        # before the stretched scheme existed.
        combined = f"{password}:{salt}:{salt_version}".encode("utf-8")
        key_bytes = hashlib.sha256(combined).digest()
    return jwk.JWK(kty="oct", k=base64url_encode(key_bytes))


async def create_encrypted_token(password: str, details: dict) -> dict[str, Any]:
    salt_version = 2
    salt = hashlib.sha256(str(uuid4()).encode()).hexdigest()[:16]

    key = _derive_encryption_key(password, salt, salt_version)

    payload: dict[str, Any] = {**details}
    plaintext = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    protected_header = {"alg": "dir", "enc": "A256GCM", "typ": "JWE"}

    token = jwe.JWE(plaintext=plaintext, protected=protected_header)
    token.add_recipient(key)
    encrypted_token = token.serialize(compact=True)

    formatted_token = f"{salt_version}:{salt}:{encrypted_token}"
    return {"security_token": formatted_token, "salt_version": salt_version}


async def decrypt_token(token: str, password: str) -> dict:
    try:
        if len(password) > MAX_TOKEN_PASSWORD_LENGTH:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Password must be max {MAX_TOKEN_PASSWORD_LENGTH} characters",
            )

        parts = token.split(":", 2)
        if len(parts) != 3:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token format")

        salt_version, salt, jwe_token = parts
        if salt_version not in ("1", "2"):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token format")
        key = _derive_encryption_key(password, salt, int(salt_version))

        jwe_obj = jwe.JWE()
        jwe_obj.deserialize(jwe_token)
        jwe_obj.decrypt(key)
        payload = json.loads(jwe_obj.payload.decode("utf-8"))
        return {**payload}

    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")

