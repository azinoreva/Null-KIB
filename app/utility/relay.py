"""
Delivery state machine for cross-server messages.

Order of operations on every outbound federated message:

1. An open link to the peer in this process -> send at once, nothing queued.
2. Otherwise the envelope goes into the SQL outbox first. Only then does the
   server prepare a connection: coordinator challenge, signature, link token,
   the peer's `/api/federation/link` call. Whatever fails after that point
   costs latency, never the message.
3. The recipient opens the websocket link right after verifying that call, so
   the initiator waits for the inbound dial and the outbox drains over it.
   There is no REST fallback: until a link opens, rows wait in the outbox and
   the sweeper retries.

A per-peer single-flight claim makes two concurrent messages (and two
uvicorn workers) share one connect attempt, and the sweeper keeps retrying
queued rows until the attempt cap.
"""
from __future__ import annotations

import asyncio
import contextlib
import os
import secrets
from time import time
from typing import Any, Optional, Tuple

from redis.asyncio import Redis
from sqlalchemy import delete, select, update

from app.database.db import SessionLocal
from app.database.models import FederationOutbox
from app.log import logger
from app.models.federation import FederationEnvelope
from app.models.messages import MessageEmit
from app.utility import link as link_util
from app.utility import peers
from app.utility.config import settings

CONNECT_CLAIM_KEY = "relay:connecting:{server_id}"
OUTBOX_BUSY_KEY = "relay:outbox:busy:{seq}"

WORKER_ID = f"{os.getpid()}-{secrets.token_hex(4)}"
_sweeper: Optional[asyncio.Task] = None


def claim_ttl() -> int:
    """Long enough to cover the whole handshake plus the peer's return dial."""
    return int(settings.link_timeout_seconds * 2 + settings.link_dial_deadline_seconds) + 5


# ---------------------------------------------------------------------------
# Envelope + outbox primitives
# ---------------------------------------------------------------------------


def build_envelope(payload: str, recipients: list) -> str:
    """
    One outgoing message, unsigned. Envelopes never carry per-message
    signatures — the link handshake did that work once, and everything after
    it moves over a socket bound to the pinned peer.
    """
    envelope = FederationEnvelope(
        senderId=settings.server_id,
        message=MessageEmit.model_validate_json(payload),
        recipients=recipients,
        timestamp=int(time()),
        nonce=secrets.token_hex(16),
        signature="",
    )
    return envelope.model_dump_json()


async def enqueue(envelope: str, server_id: str) -> None:
    async with SessionLocal() as db:
        db.add(
            FederationOutbox(
                envelope=envelope,
                target_server_id=server_id,
                created_at=int(time()),
            )
        )
        await db.commit()


async def _pending_targets() -> list[str]:
    async with SessionLocal() as db:
        rows = (
            await db.execute(
                select(FederationOutbox.target_server_id)
                .order_by(FederationOutbox.seq)
            )
        ).all()
    seen: list[str] = []
    for (target,) in rows:
        if target not in seen:
            seen.append(target)
    return seen


# ---------------------------------------------------------------------------
# Connect (the coordinator dance)
# ---------------------------------------------------------------------------


async def _claim_connect(server_id: str, redis: Redis) -> bool:
    """One connect attempt per peer across all workers, set with an expiry so
    a worker that dies mid-handshake releases it on its own."""
    key = CONNECT_CLAIM_KEY.format(server_id=server_id)
    return bool(
        await redis.set(key, WORKER_ID, nx=True, ex=claim_ttl())
    )


async def _release_connect(server_id: str, redis: Redis) -> None:
    key = CONNECT_CLAIM_KEY.format(server_id=server_id)
    owner = await redis.get(key)
    if owner is not None and owner.decode() == WORKER_ID:
        await redis.delete(key)


async def _establish_link(server_id: str) -> None:
    """
    The coordinator handshake plus the peer's link endpoint. The winner here
    is the peer, not us: after the link call succeeds the *recipient* dials
    our websocket, which is how the two processes ever share a link.
    """
    challenge, access_token = await link_util.coordinator_challenge()
    token, peer_url = await link_util.coordinator_link(
        server_id, access_token, challenge
    )
    peer = await link_util.link_call_to_peer(peer_url, token)
    await peers.pin_peer(server_id, peer.serverUrl, peer.publicKey)


# ---------------------------------------------------------------------------
# Drain the outbox
# ---------------------------------------------------------------------------


async def _claim_row(redis: Redis, seq: int) -> bool:
    return bool(
        await redis.set(OUTBOX_BUSY_KEY.format(seq=seq), WORKER_ID, nx=True, ex=20)
    )


async def _release_row(redis: Redis, seq: int) -> None:
    key = OUTBOX_BUSY_KEY.format(seq=seq)
    owner = await redis.get(key)
    if owner is not None and owner.decode() == WORKER_ID:
        await redis.delete(key)


async def _consume_row(redis: Redis, seq: int) -> None:
    async with SessionLocal() as db:
        await db.execute(
            delete(FederationOutbox).where(FederationOutbox.seq == seq)
        )
        await db.commit()
    await _release_row(redis, seq)


async def _fail_row(redis: Redis, seq: int) -> None:
    attempts = 0
    async with SessionLocal() as db:
        row = await db.get(FederationOutbox, seq)
        if row is None:
            return
        attempts = row.attempts + 1
        if attempts > settings.outbox_max_attempts:
            logger.warning(
                "Outbox row %d to %s exhausted %d attempts, giving up",
                seq,
                row.target_server_id,
                settings.outbox_max_attempts,
            )
            await db.execute(
                delete(FederationOutbox).where(FederationOutbox.seq == seq)
            )
        else:
            await db.execute(
                update(FederationOutbox)
                .where(FederationOutbox.seq == seq)
                .values(attempts=attempts)
            )
        await db.commit()
    await _release_row(redis, seq)


async def flush_outbox(redis: Redis, server_id: str) -> Tuple[int, Optional[str]]:
    """
    Empty this peer's queue over the websocket only — without a live link
    nothing goes out, rows just wait for the sweeper. Rows are claimed (NX)
    so several workers drain the same queue without double sending. Returns
    (sent, "websocket" when the last send went over a socket).
    """
    async with SessionLocal() as db:
        rows = (
            await db.execute(
                select(FederationOutbox)
                .where(FederationOutbox.target_server_id == server_id)
                .order_by(FederationOutbox.seq)
            )
        ).scalars().all()

    sent = 0
    transport: Optional[str] = None
    for row in rows:
        if not await _claim_row(redis, row.seq):
            continue  # another worker is on it
        via = await peers.send_open(server_id, row.envelope)
        if via is not None:
            await _consume_row(redis, row.seq)
            sent += 1
            transport = via
        else:
            await _fail_row(redis, row.seq)
    if sent:
        logger.info("Drained outbox for %s (%d message(s) over %s)", server_id, sent, transport)
    return sent, transport


# ---------------------------------------------------------------------------
# Deliver
# ---------------------------------------------------------------------------


async def deliver(
    server_id: str, payload: str, recipients: list, redis: Redis
) -> dict[str, Any]:
    envelope = build_envelope(payload, recipients)

    # 1. A live link means no handshake and no queueing at all.
    via = await peers.send_open(server_id, envelope)
    if via == "websocket":
        return {"transport": via, "queued": False, "error": None}

    # 2. Durable before connectable: the envelope is in the database before
    #    any coordinator round trip.
    await enqueue(envelope, server_id)

    if not settings.coordinator_url:
        return {
            "transport": None,
            "queued": True,
            "error": "coordinator url is not configured",
        }

    # 3. Single-flight the connect. A concurrent send (maybe in another
    #    worker) skips straight to waiting for the peer's dial.
    if await _claim_connect(server_id, redis):
        try:
            await _establish_link(server_id)
        except Exception as exc:
            logger.warning("Link to %s did not establish: %s", server_id, exc)
            return {"transport": None, "queued": True, "error": str(exc)}
        finally:
            await _release_connect(server_id, redis)

    # 4. Wait for the recipient to open the websocket, then drain.
    await peers.await_open_socket(
        server_id, settings.link_dial_deadline_seconds
    )
    sent, transport = await flush_outbox(redis, server_id)
    if sent:
        return {"transport": transport, "queued": False, "error": None}
    return {
        "transport": None,
        "queued": True,
        "error": "no link opened before the deadline",
    }


# ---------------------------------------------------------------------------
# Sweeper
# ---------------------------------------------------------------------------


async def _sweep(redis: Redis) -> None:
    for server_id in await _pending_targets():
        if not await _claim_connect(server_id, redis):
            continue  # some worker is already on this peer
        try:
            if (await peers.get_peer(redis, server_id)) is None:
                await _establish_link(server_id)
            elif not (await peers.await_open_socket(server_id, 2.5)):
                # We know the peer but nobody holds a link; ask the
                # coordinator again so a line can come back.
                await _establish_link(server_id)
                await peers.await_open_socket(server_id, settings.link_dial_deadline_seconds)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("Relay sweep for %s failed: %s", server_id, exc)
        finally:
            await _release_connect(server_id, redis)
        with contextlib.suppress(Exception):
            await flush_outbox(redis, server_id)


async def start_outbox_sweeper(redis: Redis) -> None:
    async def _loop() -> None:
        interval = max(settings.outbox_sweep_seconds, 1)
        while True:
            await asyncio.sleep(interval)
            try:
                await _sweep(redis)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Outbox sweeper error: %s", exc)

    global _sweeper
    _sweeper = asyncio.create_task(_loop())


async def stop_outbox_sweeper() -> None:
    if _sweeper is not None:
        _sweeper.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await _sweeper
        _sweeper = None
    await link_util.close()
