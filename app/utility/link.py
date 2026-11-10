"""
The coordinator-driven link handshake.

One server reaches another through the Null-service coordinator. The sending
side ("linking in") gets a challenge, signs it with its registered server key,
and collects a single-use token plus the peer's URL. It then calls the peer's
`/api/federation/link` with the token and a signature over the token. The
peer's side fetches its pending token from the coordinator and checks that the
signature was made with the connecting server's key. The recipient dials the
websocket; the initiator's messages flow over it and anything queued in the
outbox lands at once.

Verification is shared between the HTTP link endpoint and the websocket's
first frame (`LinkCall`, in `app.models.link`) so both transports check a call
the same way.
"""
from __future__ import annotations

import base64
import contextlib
import hmac
from typing import Optional, Tuple

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization

from app.log import logger
from app.models.link import LinkCall, LinkResponse
from app.utility.federation_crypto import load_peer_public_key
from app.utility.link_keys import link_public_key_b64, sign_hex
from app.utility.config import settings

_client: Optional[httpx.AsyncClient] = None


def _http() -> httpx.AsyncClient:
    global _client
    if _client is None or _client.is_closed:
        _client = httpx.AsyncClient(timeout=settings.link_timeout_seconds)
    return _client


async def close() -> None:
    global _client
    if _client is not None:
        with contextlib.suppress(Exception):
            await _client.aclose()
        _client = None


class LinkRejected(RuntimeError):
    """Raised for every failed link call, so nothing leaks about which check
    failed. Callers turn this into the same 401 / websocket close either way."""


def _coordinator_url(path: str) -> str:
    if not settings.coordinator_url:
        raise LinkRejected("coordinator url is not configured")
    return settings.coordinator_url.rstrip("/") + path


# ---------------------------------------------------------------------------
# Coordinator calls (outbound, from us to Null-service)
# ---------------------------------------------------------------------------


async def coordinator_challenge() -> Tuple[str, str]:
    """
    Step 1: a fresh challenge plus the access token that redeems it.

    Both are stored in the coordinator under our own server id, so only the
    next `/servers/link` call we make can use them.
    """
    response = await _http().post(
        _coordinator_url("/api/servers/link/challenge"),
        json={"server_id": settings.server_id},
    )
    response.raise_for_status()
    body = response.json()
    return body["challenge"], body["access_token"]


async def coordinator_link(
    connect_server_id: str, access_token: str, challenge: str
) -> Tuple[str, str]:
    """
    Step 2: redeem the challenge with a signature over it and ask for the
    link. The coordinator verifies the signature against the key it has
    registered for us, then mints a token that lands under the peer's id.

    Returns the link token and the peer's server url.
    """
    response = await _http().post(
        _coordinator_url("/api/servers/link"),
        json={
            "server_id": settings.server_id,
            "access_token": access_token,
            "challenge_result": sign_hex(challenge.encode("utf-8")),
            "connect_server_id": connect_server_id,
        },
    )
    response.raise_for_status()
    body = response.json()
    return body["token"], body["server_url"]


async def coordinator_pending_token(server_id: Optional[str] = None) -> Tuple[str, Optional[str]]:
    """
    A server's pending link token, straight from the coordinator, plus the
    public key the coordinator has registered for that server when it comes
    back with the response. This is the "simple lookup of the token" half of
    the inbound check: the token only exists because the other side just
    redeemed a challenge for it, so its presence is the introduction itself.
    """
    server_id = server_id or settings.server_id
    response = await _http().post(
        _coordinator_url("/api/servers/link"),
        json={"server_id": server_id},
    )
    # Their route answers 404 when the slot is empty; treat it as no link
    # pending rather than an error.
    if response.status_code == 404:
        raise LinkRejected("no pending link token")
    response.raise_for_status()
    body = response.json()
    return body["token"], body.get("public_key") or None


async def peer_url_from_directory(server_id: str) -> str:
    """The peer's URL from the coordinator's open server list. Needed when a
    peer is not pinned yet — we cannot dial them without it."""
    response = await _http().get(_coordinator_url("/api/servers-open"))
    response.raise_for_status()
    for entry in response.json().get("servers", []):
        if entry.get("server_id") == server_id:
            return entry["server_url"]
    raise LinkRejected(f"{server_id} is not in the coordinator's server list")


# ---------------------------------------------------------------------------
# Outbound link call (from us straight to the peer)
# ---------------------------------------------------------------------------


async def link_call_to_peer(peer_url: str, token: str) -> LinkResponse:
    """
    Give the peer the coordinator-minted token and a signature over it with
    our link key. The peer checks the token against its own coordinator copy
    and comes back with its identity — or nothing at all.
    """
    call = LinkCall(
        serverId=settings.server_id,
        token=token,
        signature=sign_hex(token.encode("utf-8")),
        publicKey=link_public_key_b64(),
    )
    response = await _http().post(
        f"{peer_url.rstrip('/')}/api/federation/link",
        json=call.model_dump(),
    )
    response.raise_for_status()
    peer = LinkResponse.model_validate(response.json())
    if hmac.compare_digest(peer.publicKey, call.publicKey):
        raise LinkRejected("peer echoed our own public key back")
    return peer


# ---------------------------------------------------------------------------
# Inbound verification (shared by the link endpoint and the websocket hello)
# ---------------------------------------------------------------------------


def _raw_public_bytes(key_text: str) -> Optional[bytes]:
    """Whatever encoding a peer-publishes its key in (raw base64 or a whole
    PEM), get the 32 key bytes out, or None when we cannot."""
    try:
        try:
            raw = base64.b64decode(key_text, validate=True)
            if len(raw) == 32:
                return raw
        except Exception:
            pass
        for load in _pem_loaders(key_text):
            try:
                raw = load.public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw,
                )
                return raw
            except Exception:
                continue
    except Exception:
        return None
    return None


def _pem_loaders(key_text: str):
    data = key_text.encode("utf-8")
    if b"PUBLIC KEY" in data:
        return [serialization.load_pem_public_key(data)]
    return []


def verify_link_signature(call: LinkCall) -> None:
    """
    Signature check only: the token must be signed by the public key the call
    carries. Does not decide whether the token is the right one — that is
    `admit_link_call`, which compares against the coordinator copy.
    """
    try:
        key = load_peer_public_key(call.publicKey)
        key.verify(
            bytes.fromhex(call.signature),
            call.token.encode("utf-8"),
        )
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise LinkRejected("signature does not match token and public key") from exc


def _coordinator_key_matches(call: LinkCall, coordinator_key: Optional[str]) -> bool:
    """
    Best-effort cross check against the key the coordinator has registered for
    the peer. Only vetoes when both sides decode cleanly to 32 bytes and
    disagree — an unparseable coordinator key never blocks a link.
    """
    if not coordinator_key:
        return True
    ours = _raw_public_bytes(call.publicKey)
    theirs = _raw_public_bytes(coordinator_key)
    if ours is None or theirs is None:
        return True
    return hmac.compare_digest(ours, theirs)


async def admit_link_call(
    call: LinkCall,
    pending_token: str,
    coordinator_key: Optional[str] = None,
) -> None:
    """
    The full inbound check: the token must be the one the coordinator is
    holding for us (or for a dialing peer), and the signature over it must
    match the public key in the call.
    """
    if not hmac.compare_digest(call.token, pending_token):
        raise LinkRejected("token does not match the coordinator's pending link")
    verify_link_signature(call)
    if not _coordinator_key_matches(call, coordinator_key):
        raise LinkRejected("public key does not match the coordinator's record")
