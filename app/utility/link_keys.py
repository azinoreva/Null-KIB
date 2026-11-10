"""
The key this server presents when it links to another server.

Deliberately separate from `federation_crypto`: that one makes the *envelope*
signatures, this one signs the link handshake bits (the coordinator challenge
and the link token). Both are Ed25519, both ship the same raw-32 base64
format, but they are different keys so a compromise of one does not hand over
the other.

Precedence matches `federation_crypto._federation_key_bytes`: the key can come
from the environment (base64 of a raw 32-byte seed or of a whole PEM file),
otherwise the .pem beside the repo is used (`scripts/create_server_keys.py`).
"""
from __future__ import annotations

import base64
from functools import lru_cache
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from app.utility.config import settings

LINK_KEY_DIR = Path(__file__).resolve().parent.parent.parent
LINK_PRIVATE_KEY_FILE = LINK_KEY_DIR / "server_private_key.pem"

SEED_LENGTH = 32


class LinkKeyMissing(RuntimeError):
    pass


def _link_key_bytes() -> bytes:
    data: bytes | None = None
    if settings.server_private_key:
        try:
            data = base64.b64decode(settings.server_private_key, validate=True)
        except Exception:
            data = None
        if data is not None and b"PRIVATE KEY" not in data and len(data) != SEED_LENGTH:
            data = None  # not a seed either; fall through to the .pem
    if data is None and LINK_PRIVATE_KEY_FILE.exists():
        data = LINK_PRIVATE_KEY_FILE.read_bytes()
    if data is None:
        raise LinkKeyMissing(
            "Link signing key is not configured (set SERVER_PRIVATE_KEY or run "
            "scripts/create_server_keys.py to produce server_private_key.pem)"
        )
    return data


@lru_cache(maxsize=1)
def load_link_private_key() -> Ed25519PrivateKey:
    data = _link_key_bytes()
    if len(data) == SEED_LENGTH:
        key = Ed25519PrivateKey.from_private_bytes(data)
    else:
        key = serialization.load_pem_private_key(data, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise LinkKeyMissing("Link private key is not an Ed25519 key")
    return key


def link_public_key_b64() -> str:
    """
    The value handed to peers during the link handshake. Compact single-line
    base64 of the raw 32 key bytes, the same format `verify_envelope` style
    loaders expect.
    """
    raw = load_link_private_key().public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(raw).decode("ascii")


def sign_hex(payload: bytes) -> str:
    """
    Signature over raw bytes, hex-encoded. The coordinator's ServerLinkRequest
    pins `challenge_result` to exactly 128 hex characters, and the peer link
    endpoints reuse that format for the token signature, so a raw 64-byte
    Ed25519 signature in lowercase hex is the single format both sides take.
    """
    return load_link_private_key().sign(payload).hex()
