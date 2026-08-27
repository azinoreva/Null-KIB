from __future__ import annotations

import base64
import json
import time
from pathlib import Path
from typing import Annotated

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field

from app.utility.auth import require_jwe_auth
from app.utility.config import settings

router = APIRouter(prefix="", tags=["servers"])

SERVER_FILE = (
    Path(__file__).resolve().parent.parent / "utility" / "servers.json"
)
# Use a DB to populate this later on.


def load_servers():
    try:
        with SERVER_FILE.open("r", encoding="utf-8") as f:
            servers = json.load(f)

        if not isinstance(servers, list):
            raise ValueError("Server file must contain a list.")

        return servers

    except FileNotFoundError:
        raise HTTPException(
            status_code=500,
            detail="Server configuration file not found."
        )

    except (json.JSONDecodeError, ValueError):
        raise HTTPException(
            status_code=500,
            detail="Invalid server configuration."
        )


# ============================================================
# Configuration
# ============================================================

CREDENTIAL_TTL_SECONDS = 60 * 60
MAX_CREDENTIAL_TTL_SECONDS = 60 * 60 * 24 * 7


# ============================================================
# Base64url helpers
# ============================================================

def b64u_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def b64u_decode(value: str) -> bytes:
    try:
        padding = "=" * (-len(value) % 4)
        return base64.urlsafe_b64decode(value + padding)
    except Exception as exc:
        raise ValueError("Invalid base64url") from exc


# ============================================================
# Canonical serialization
# ============================================================

def canonical_json(value: dict) -> bytes:
    """
    MUST remain stable forever.

    The Authority signs this exact representation.
    Client NULL servers verify this exact representation.
    """

    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


# ============================================================
# Credential
# ============================================================

class CredentialPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: int = Field(
        default=1,
        ge=1,
        le=1,
    )

    user_id: str = Field(
        min_length=1,
        max_length=128,
    )

    server_id: str = Field(
        min_length=1,
        max_length=128,
    )

    # Ed25519 public key, base64url encoded.
    user_public_key: str = Field(
        min_length=43,
        max_length=43,
    )

    issued_at: int = Field(gt=0)

    expires_at: int = Field(gt=0)


class Credential(CredentialPayload):
    # Authority signature over CredentialPayload.
    signature: str = Field(
        min_length=86,
        max_length=86,
    )


class IssueCredentialRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    server_id: str = Field(
        min_length=1,
        max_length=128,
    )

    user_public_key: str = Field(
        min_length=43,
        max_length=43,
    )


class IssueCredentialResponse(BaseModel):
    credential: Credential


# ============================================================
# Authority signing key
# ============================================================

class AuthoritySigner:
    """
    Holds the NULL Authority signing key.

    The private key should be loaded from a secret manager,
    environment variable, HSM, etc.

    It MUST NOT be placed in the client NULL server.
    """

    def __init__(self, private_key_b64: str):
        try:
            raw = b64u_decode(private_key_b64)

            if len(raw) == 32:
                self._private_key = Ed25519PrivateKey.from_private_bytes(raw)
            else:
                private_key = serialization.load_der_private_key(
                    raw,
                    password=None,
                )
                if not isinstance(private_key, Ed25519PrivateKey):
                    raise ValueError("Authority key is not an Ed25519 key")
                self._private_key = private_key

        except Exception as exc:
            raise RuntimeError(
                "Invalid Authority private key"
            ) from exc

    @property
    def public_key(self) -> str:
        raw = self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

        return b64u_encode(raw)

    def sign(self, payload: bytes) -> str:
        signature = self._private_key.sign(payload)
        return b64u_encode(signature)


# ============================================================
# Dependency
# ============================================================

def get_authority_signer() -> AuthoritySigner:
    raw_key = settings.signing_key   # assume this is a base64 string
    if raw_key is None:
        raise RuntimeError("Authority private key not configured")
    return AuthoritySigner(raw_key)


Signer = Annotated[
    AuthoritySigner,
    Depends(get_authority_signer),
]


# ============================================================
# Validation
# ============================================================

def validate_user_public_key(
    public_key_b64: str,
) -> None:

    try:
        public_key = b64u_decode(public_key_b64)

        if len(public_key) != 32:
            raise ValueError(
                "Invalid Ed25519 public key length"
            )

    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid user public key",
        )


def build_payload(
    request: IssueCredentialRequest,
    issued_at: int,
    expires_at: int,
    user_id: str
) -> CredentialPayload:

    return CredentialPayload(
        version=1,
        user_id=user_id,
        server_id=request.server_id,
        user_public_key=request.user_public_key,
        issued_at=issued_at,
        expires_at=expires_at,
    )


# ============================================================
# Authorization policy
# ============================================================

async def authorize_credential_issue(
    user_id: str,
    server_id: str,
) -> None:
    """
    THIS is where your actual database/business logic goes.

    Examples:

        user exists?
        server exists?
        server belongs to this customer?
        user's account active?
        server subscription active?
        user permitted on this server?

    Raise HTTPException if anything fails.
    """

    # Replace this with your real DB queries.

    user_exists = True
    server_exists = True
    user_allowed_on_server = True

    if not user_exists:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    if not server_exists:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Server not found",
        )

    if not user_allowed_on_server:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User is not authorized for this server",
        )


# ============================================================
# Issue credential
# ============================================================

@router.post(
    "/users/credentials",
    response_model=IssueCredentialResponse,
    status_code=status.HTTP_201_CREATED,
)
async def issue_user_credential(
    request: IssueCredentialRequest,
    signer: Signer,
    user: dict = Depends(require_jwe_auth),
):
    """
    Issue a credential binding:

        user_id
             +
        user_public_key
             +
        server_id

    to the NULL Authority.

    The resulting credential can be verified by the
    client NULL server WITHOUT contacting this Authority.
    """

    # --------------------------------------------------------
    # Validate public key
    # --------------------------------------------------------

    validate_user_public_key(
        request.user_public_key
    )

    # --------------------------------------------------------
    # Check authorization
    # --------------------------------------------------------

    await authorize_credential_issue(
        user_id=user["sub"],
        server_id=request.server_id,
    )

    # --------------------------------------------------------
    # Issue timestamps
    # --------------------------------------------------------

    now = int(time.time())

    expires_at = (
        now + CREDENTIAL_TTL_SECONDS
    )

    if (
        expires_at - now
        > MAX_CREDENTIAL_TTL_SECONDS
    ):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Invalid credential configuration",
        )

    # --------------------------------------------------------
    # Build signed payload
    # --------------------------------------------------------

    payload = build_payload(
        request=request,
        issued_at=now,
        expires_at=expires_at,
        user_id=user["sub"],
    )

    payload_bytes = canonical_json(
        payload.model_dump()
    )

    # --------------------------------------------------------
    # Authority signature
    # --------------------------------------------------------

    signature = signer.sign(
        payload_bytes
    )

    credential = Credential(
        **payload.model_dump(),
        signature=signature,
    )

    return IssueCredentialResponse(
        credential=credential
    )


# ============================================================
# List servers
# ============================================================

@router.get("/servers")
async def get_servers(user: dict = Depends(require_jwe_auth)):
    return {"servers": load_servers()}