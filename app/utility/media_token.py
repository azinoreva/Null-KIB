"""
Signed media tokens: `base64url(payload).base64url(signature)`.

The signature covers the exact payload bytes that travel in the URL, so the
verifier never re-serialises JSON and the two servers never have to agree on a
canonical form. The payload is signed, NOT encrypted: anyone holding the URL
can read it.

This file depends only on `cryptography` and the standard library, so the media
server can copy it unchanged. Verifier checklist (the media server's job):

  1. decode_token(token, public_key, action="upload" | "download"), where the
     action comes from the URL path segment. A download token must never work
     on an upload path or the other way round.
  2. Upload: reject bodies larger than payload["size"], and accept a given
     payload["file_id"] only once.
  3. Download: serve the file named by payload["file_id"]. Use the stored
     file's real size, not payload["size"].
"""
import base64
import binascii
import json
import time
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


class MediaTokenError(ValueError):
    """Any reason a token must be refused. Callers answer 401/403 and nothing more."""


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def encode_token(payload: dict, private_key: Ed25519PrivateKey) -> str:
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    signature = private_key.sign(body)
    return f"{_b64u_encode(body)}.{_b64u_encode(signature)}"


def decode_token(
    token: str,
    public_key: Ed25519PublicKey,
    *,
    action: str,
    now: Optional[int] = None,
) -> dict:
    """Return the payload if the signature, action and expiry all check out."""
    try:
        body_part, sig_part = token.split(".")
        body = _b64u_decode(body_part)
        signature = _b64u_decode(sig_part)
        public_key.verify(signature, body)
        payload = json.loads(body)
    except (ValueError, binascii.Error, InvalidSignature) as exc:
        raise MediaTokenError("invalid token") from exc

    if not isinstance(payload, dict) or payload.get("action") != action:
        raise MediaTokenError("wrong token action")

    expires = payload.get("expires")
    current = int(time.time()) if now is None else now
    if not isinstance(expires, int) or expires <= current:
        raise MediaTokenError("token expired")

    return payload


def public_key_b64u(private_key: Ed25519PrivateKey) -> str:
    """The value to register with the media server (raw 32-byte public key)."""
    raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return _b64u_encode(raw)