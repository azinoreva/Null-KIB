from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from dataclasses import dataclass

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field
from redis.asyncio import Redis
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives import serialization

from app.utility.config import settings


router = APIRouter(prefix="/auth", tags=["authentication"])


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

# This is YOUR NULL AUTHORITY public key.
# It is safe to distribute with the server.
AUTHORITY_PUBLIC_KEY_B64 = "MCowBQYDK2VwAyEAySY7GxlHNxyhGPmkvez+Tt0lwCdbnZHglJuUxdE5wLM="

CHALLENGE_TTL_SECONDS = 60


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def b64u_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def b64u_decode(value: str) -> bytes:
    try:
        padding = "=" * (-len(value) % 4)
        return base64.urlsafe_b64decode(value + padding)
    except Exception as exc:
        raise ValueError("Invalid base64url") from exc


def canonical_json(value: dict) -> bytes:
    """
    The exact representation that the Authority signs.

    Both Authority and server MUST use this exact canonicalization.
    """
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def credential_payload(credential: "Credential") -> dict:
    return {
        "version": credential.version,
        "user_id": credential.user_id,
        "server_id": credential.server_id,
        "user_public_key": credential.user_public_key,
        "issued_at": credential.issued_at,
        "expires_at": credential.expires_at,
    }


def credential_bytes(credential: "Credential") -> bytes:
    return canonical_json(credential_payload(credential))


def credential_hash(credential: "Credential") -> str:
    return hashlib.sha256(
        credential_bytes(credential)
    ).hexdigest()




def get_authority_public_key() -> Ed25519PublicKey:
    try:
        der = base64.b64decode(AUTHORITY_PUBLIC_KEY_B64)

        return serialization.load_der_public_key(der)

    except Exception as exc:
        raise RuntimeError(
            "Invalid NULL authority public key configuration"
        ) from exc

AUTHORITY_PUBLIC_KEY = get_authority_public_key()


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

class Credential(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: int = Field(ge=1, le=1)

    user_id: str = Field(
        min_length=1,
        max_length=128,
    )

    server_id: str = Field(
        min_length=1,
        max_length=128,
    )

    # Ed25519 public key encoded using base64url.
    user_public_key: str = Field(
        min_length=40,
        max_length=64,
    )

    issued_at: int = Field(gt=0)
    expires_at: int = Field(gt=0)

    # Signature produced by NULL Authority.
    signature: str = Field(
        min_length=80,
        max_length=128,
    )


class ChallengeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    credential: Credential


class ChallengeResponse(BaseModel):
    challenge_id: str
    challenge: str
    expires_at: int


class VerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    credential: Credential

    challenge_id: str = Field( min_length=32, max_length=128)
    invite_code: str = Field(..., max_length=32) 

    # Signature over the challenge.
    proof: str = Field(
        min_length=80,
        max_length=128,
    )


class VerifyResponse(BaseModel):
    authenticated: bool
    user_id: str


# ---------------------------------------------------------------------------
# Redis dependency
# ---------------------------------------------------------------------------

async def get_redis(request: Request) -> Redis:
    redis = request.app.state.redis

    if redis is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service unavailable",
        )

    return redis


# ---------------------------------------------------------------------------
# Credential validation
# ---------------------------------------------------------------------------

def validate_credential(credential: Credential) -> None:
    now = int(time.time())

    # Credential must be intended for THIS server.
    if not secrets.compare_digest(
        credential.server_id,
        settings.server_id,
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Credential is not valid for this server",
        )

    # Prevent credentials with nonsense timestamps.
    if credential.issued_at > now:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Credential is not yet valid",
        )

    if credential.expires_at <= now:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Credential has expired",
        )

    # Sanity check lifetime.
    if credential.expires_at <= credential.issued_at:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid credential lifetime",
        )

    # Decode and validate Ed25519 public key.
    try:
        public_key_bytes = b64u_decode(
            credential.user_public_key
        )

        if len(public_key_bytes) != 32:
            raise ValueError("Invalid Ed25519 public key")

    except Exception:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid user public key",
        )

    # Verify Authority signature.
    try:
        AUTHORITY_PUBLIC_KEY.verify(
            b64u_decode(credential.signature),
            credential_bytes(credential),
        )

    except (InvalidSignature, ValueError, TypeError):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid authority credential",
        )


# ---------------------------------------------------------------------------
# Challenge
# ---------------------------------------------------------------------------

@router.post(
    "/challenge",
    response_model=ChallengeResponse,
)
async def create_challenge(
    request: ChallengeRequest,
    redis: Redis = Depends(get_redis),
):
    credential = request.credential

    validate_credential(credential)

    challenge_id = b64u_encode(
        secrets.token_bytes(32)
    )

    challenge = secrets.token_bytes(32)

    expires_at = int(time.time()) + CHALLENGE_TTL_SECONDS

    # Bind the challenge to this exact credential.
    #
    # The value contains the challenge itself and the credential hash.
    #
    # NX means the key can never accidentally be overwritten.
    redis_key = f"null:auth:challenge:{challenge_id}"

    stored_value = json.dumps(
        {
            "challenge": b64u_encode(challenge),
            "credential_hash": credential_hash(credential),
        },
        separators=(",", ":"),
    )

    created = await redis.set(
        redis_key,
        stored_value,
        ex=CHALLENGE_TTL_SECONDS,
        nx=True,
    )

    if not created:
        # Cryptographically negligible, but handle it anyway.
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Unable to create authentication challenge",
        )

    return ChallengeResponse(
        challenge_id=challenge_id,
        challenge=b64u_encode(challenge),
        expires_at=expires_at,
    )


# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------

@router.post(
    "/verify",
    response_model=VerifyResponse,
)
async def verify_authentication(
    request: VerifyRequest,
    redis: Redis = Depends(get_redis),
):
    credential = request.credential

    # Validate the Authority credential again.
    #
    # Never assume that because /challenge was called previously,
    # this request is trustworthy.
    validate_credential(credential)

    # In this place confirm invite pin and after that store the invite with the user_id, so every time the user wants to login to this same server he needs the invite pin 

    redis_key = f"null:auth:challenge:{request.challenge_id}"

    # Atomically retrieve and delete the challenge.
    #
    # GETDEL prevents two concurrent requests from successfully
    # using the same challenge.
    stored = await redis.getdel(redis_key)

    if stored is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication challenge",
        )

    try:
        challenge_data = json.loads(stored)

        challenge = b64u_decode(
            challenge_data["challenge"]
        )

        expected_credential_hash = (
            challenge_data["credential_hash"]
        )

    except (KeyError, ValueError, TypeError, json.JSONDecodeError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication challenge",
        )

    # Make sure the challenge was issued for EXACTLY this credential.
    actual_credential_hash = credential_hash(
        credential
    )

    if not secrets.compare_digest(
        expected_credential_hash,
        actual_credential_hash,
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Challenge does not belong to credential",
        )

    # Load user's public key directly from the credential.
    try:
        user_public_key = Ed25519PublicKey.from_public_bytes(
            b64u_decode(credential.user_public_key)
        )
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid user public key",
        )

    # Verify that the connecting device actually possesses
    # the private key corresponding to the public key authorized
    # by NULL Authority.
    try:
        user_public_key.verify(
            b64u_decode(request.proof),
            challenge,
        )

    except (InvalidSignature, ValueError, TypeError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid user proof",
        )

    return VerifyResponse(
        authenticated=True,
        user_id=credential.user_id,
    )