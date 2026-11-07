"""
Invite pins: the gate for joining a private server. `/auth/server-entry`
validates the pin the candidate presents (see routes/authorisations.py);
these helpers own the storage and the rules.

PostgreSQL is the only home. Unlike bans there is no Redis mirror: the check
runs once per entry attempt, not on every request, so there is nothing hot
enough to cache.

 kind       behaviour
----------  --------------------------------------------------------------
permanent   The standing invite. Creating a new one revokes the previous,
            so "until changed" means at most one is live at a time.
single_use  One redemption (one new account); records who used it and when.
            Optional TTL through expires_at.

Only the SHA-256 hash of the pin is stored, so a database dump never hands
out a working pin. Pins are 8 alphanumeric characters, generated with
nanoid; an admin may also choose their own 8-character pin.
"""
import hashlib
import re
import time
from uuid import uuid4

from nanoid import generate as nanoid_generate
from sqlalchemy import or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.models import InvitePin

# Alphanumeric: upper + lower + digits.
PIN_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
PIN_LENGTH = 8
_PIN_PATTERN = re.compile(f"[{re.escape(PIN_ALPHABET)}]{{{PIN_LENGTH}}}")

KIND_PERMANENT = "permanent"
KIND_SINGLE_USE = "single_use"
KINDS = (KIND_PERMANENT, KIND_SINGLE_USE)


def generate_pin() -> str:
    return nanoid_generate(PIN_ALPHABET, PIN_LENGTH)


def pin_is_well_formed(pin: str) -> bool:
    return bool(_PIN_PATTERN.fullmatch(pin or ""))


def hash_pin(pin: str) -> str:
    return hashlib.sha256(pin.encode("utf-8")).hexdigest()


async def create_pin(
    db: AsyncSession,
    kind: str,
    created_by: str,
    pin: str | None = None,
    expires_in: int | None = None,
) -> tuple[InvitePin, str]:
    """Create one pin. Returns (row, plaintext); the plaintext is shown once.

    kind is "permanent" or "single_use". pin may be omitted to have one
    generated; a self-chosen pin must be 8 alphanumeric characters.
    expires_in (seconds) sets a TTL; permanent pins normally omit it.
    """
    if kind not in KINDS:
        raise ValueError("kind must be 'permanent' or 'single_use'")
    if pin is not None and not pin_is_well_formed(pin):
        raise ValueError("pin must be 8 alphanumeric characters")

    now = int(time.time())
    plaintext = pin if pin is not None else generate_pin()

    if kind == KIND_PERMANENT:
        # "Until changed": bring down any standing permanent pin first.
        await db.execute(
            update(InvitePin)
            .where(
                InvitePin.kind == KIND_PERMANENT,
                InvitePin.revoked.is_(False),
            )
            .values(revoked=True)
        )

    # A pin already on file (even revoked) is refused, so history stays
    # unambiguous about which row a redemption belongs to.
    existing = await db.execute(
        select(InvitePin.pin_id).where(InvitePin.pin_hash == hash_pin(plaintext))
    )
    if existing.first() is not None:
        raise ValueError("that pin already exists")

    row = InvitePin(
        pin_id=str(uuid4()),
        pin_hash=hash_pin(plaintext),
        kind=kind,
        created_by=created_by,
        created_at=now,
        expires_at=now + expires_in if expires_in else None,
        revoked=False,
    )
    db.add(row)
    await db.commit()
    return row, plaintext


async def consume_pin(db: AsyncSession, pin: str, user_id: str) -> str:
    """Validate a pin for server entry. Returns "ok" or the failure reason
    ("invalid" | "used" | "expired" | "revoked") — for the log, never the
    response, which only ever says the pin is invalid.

    Single-use redemption is one guarded UPDATE (used_at IS NULL): if two
    entrants race the same pin, Postgres serialises them on the row lock and
    only one UPDATE matches, so one pin never admits two accounts.
    """
    if not pin_is_well_formed(pin):
        return "invalid"
    now = int(time.time())
    pin_hash = hash_pin(pin)

    result = await db.execute(
        update(InvitePin)
        .where(
            InvitePin.pin_hash == pin_hash,
            InvitePin.kind == KIND_SINGLE_USE,
            InvitePin.revoked.is_(False),
            InvitePin.used_at.is_(None),
            or_(InvitePin.expires_at.is_(None), InvitePin.expires_at > now),
        )
        .values(used_by=user_id, used_at=now)
    )
    if (result.rowcount or 0) > 0:
        await db.commit()
        return "ok"

    # Permanent pins are read-only here.
    standing = (await db.execute(
        select(InvitePin.pin_id).where(
            InvitePin.pin_hash == pin_hash,
            InvitePin.kind == KIND_PERMANENT,
            InvitePin.revoked.is_(False),
            or_(InvitePin.expires_at.is_(None), InvitePin.expires_at > now),
        )
    )).first()
    if standing is not None:
        return "ok"

    # Diagnose the failure for the log; the route reports one generic reason.
    row = (await db.execute(
        select(InvitePin).where(InvitePin.pin_hash == pin_hash)
    )).first()
    if row is None:
        return "invalid"
    if row.revoked:
        return "revoked"
    if row.kind == KIND_SINGLE_USE and row.used_at is not None:
        return "used"
    if row.expires_at is not None and row.expires_at <= now:
        return "expired"
    return "invalid"


async def revoke_pin(db: AsyncSession, pin_id: str) -> bool:
    """Revoke by id. Returns whether a live row was found."""
    result = await db.execute(
        update(InvitePin)
        .where(InvitePin.pin_id == pin_id, InvitePin.revoked.is_(False))
        .values(revoked=True)
    )
    await db.commit()
    return (result.rowcount or 0) > 0


async def list_pins(db: AsyncSession, limit: int = 100) -> list[InvitePin]:
    result = await db.execute(
        select(InvitePin).order_by(InvitePin.created_at.desc()).limit(limit)
    )
    return list(result.scalars())
