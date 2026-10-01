from __future__ import annotations

import base64
import json
from functools import lru_cache
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from redis.asyncio import Redis

from app.utility.config import settings

FEDERATION_KEY_DIR = Path(__file__).resolve().parent.parent.parent
FEDERATION_PRIVATE_KEY_FILE = FEDERATION_KEY_DIR / "federation_private_key.pem"
FEDERATION_PUBLIC_KEY_FILE = FEDERATION_KEY_DIR / "federation_public_key.pem"

NONCE_KEY = "s2s:nonce:{sender_id}"


class FederationKeyMissing(RuntimeError):
    pass


def _federation_key_bytes(env_value: str, pem_path: Path, what: str) -> bytes:
    """
    Same precedence as `auth._server_key_bytes`: deployment passes the key
    base64 encoded in the environment, local development falls back to the
    .pem beside the repo.
    """
    if env_value:
        try:
            return base64.b64decode(env_value, validate=True)
        except Exception as exc:
            raise FederationKeyMissing(
                f"Federation {what} in the environment is not valid base64: {exc}"
            ) from exc
    if not pem_path.exists():
        raise FederationKeyMissing(
            f"Federation {what} is not configured (set the env var or run "
            f"scripts/create_federation_keys.py to produce {pem_path.name})"
        )
    return pem_path.read_bytes()


@lru_cache(maxsize=1)
def load_federation_private_key() -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(
        _federation_key_bytes(
            settings.federation_private_key,
            FEDERATION_PRIVATE_KEY_FILE,
            "private key",
        ),
        password=None,
    )
    if not isinstance(key, Ed25519PrivateKey):
        raise FederationKeyMissing("Federation private key is not an Ed25519 key")
    return key


@lru_cache(maxsize=1)
def load_federation_public_key() -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(
        _federation_key_bytes(
            settings.federation_public_key,
            FEDERATION_PUBLIC_KEY_FILE,
            "public key",
        )
    )
    if not isinstance(key, Ed25519PublicKey):
        raise FederationKeyMissing("Federation public key is not an Ed25519 key")
    return key


def federation_public_key_b64() -> str:
    """
    The value published in the directory. Compact single-line base64 of the
    raw 32 key bytes, which is what a peer feeds back to `verify_envelope`.
    """
    raw = load_federation_public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(raw).decode("ascii")


def load_peer_public_key(public_key_b64: str) -> Ed25519PublicKey:
    """Turn a directory entry's `publicKey` into a usable verifier."""
    try:
        raw = base64.b64decode(public_key_b64, validate=True)
    except Exception as exc:
        raise ValueError(f"peer public key is not valid base64: {exc}") from exc
    if len(raw) != 32:
        raise ValueError(f"peer public key is {len(raw)} bytes, expected 32")
    return Ed25519PublicKey.from_public_bytes(raw)


def canonical_bytes(payload: dict) -> bytes:
    """
    Byte-for-byte reproducible serialisation. Both ends must agree on this
    exactly, so key order and separators are pinned rather than left to
    whatever `json.dumps` feels like doing.
    """
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def sign_payload(payload: dict) -> str:
    return base64.b64encode(
        load_federation_private_key().sign(canonical_bytes(payload))
    ).decode("ascii")


def verify_envelope(envelope, public_key_b64: str) -> bool:
    """
    Constant-time-ish signature check against the key the directory attributes
    to this sender. Returns False rather than raising so callers can treat
    every failure mode the same way.
    """
    try:
        key = load_peer_public_key(public_key_b64)
        signature = base64.b64decode(envelope.signature, validate=True)
        key.verify(signature, canonical_bytes(envelope.signing_payload()))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


async def check_and_record_nonce(redis: Redis, sender_id: str, nonce: str, now: int) -> bool:
    """
    True the first time a nonce is seen, False on every repeat.

    The window is enforced separately by the caller; this only stops a
    captured envelope from being replayed inside it. `ZADD NX` makes the
    check-and-record atomic, so two concurrent copies of the same envelope
    cannot both get through.
    """
    key = NONCE_KEY.format(sender_id=sender_id)
    pipe = redis.pipeline()
    pipe.zremrangebyscore(key, 0, now - settings.federation_nonce_ttl_seconds)
    pipe.zadd(key, {nonce: now}, nx=True)
    pipe.expire(key, settings.federation_nonce_ttl_seconds)
    results = await pipe.execute()
    # ZADD NX returns 1 when the member was added and 0 when it was already
    # there. Testing `is not None` would let every replay through.
    return results[1] == 1


def timestamp_is_fresh(timestamp: int, now: int) -> bool:
    return abs(now - timestamp) <= settings.federation_clock_skew_seconds
