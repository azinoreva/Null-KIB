from __future__ import annotations

from pydantic import BaseModel, Field, field_validator

from app.models.federation import PeerServer


class LinkCall(BaseModel):
    """
    What one server sends another to prove it holds a live link token.

    The same shape is used everywhere the token crosses a server boundary:
    the body of `POST /api/federation/link` and the first frame of a link
    websocket. `signature` is a raw 64-byte Ed25519 signature over the token
    bytes, hex-encoded, and `publicKey` is the signer's raw-32 base64 key —
    the peer verifies the signature against the key supplied here, then pins
    that key in its `peers` table for every later envelope check.
    """

    serverId: str = Field(..., max_length=64, min_length=1)
    token: str = Field(..., max_length=64, min_length=1)
    signature: str = Field(..., max_length=128, min_length=128, pattern=r"^[0-9a-fA-F]{128}$")
    publicKey: str = Field(..., max_length=128, min_length=40)


class LinkResponse(BaseModel):
    """
    What this server answers with once a link call checks out: its own
    identity, so the initiator can pin it without a second round trip.
    """

    serverId: str = Field(..., max_length=64)
    publicKey: str = Field(..., max_length=128)
    serverUrl: str = Field(..., max_length=150)

    @field_validator("serverUrl")
    @classmethod
    def _http_url(cls, v: str) -> str:
        if not v.startswith(("http://", "https://")):
            raise ValueError("serverUrl must be an absolute http(s) URL")
        return v.rstrip("/")


__all__ = ["LinkCall", "LinkResponse", "PeerServer"]
