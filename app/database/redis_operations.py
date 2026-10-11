"""Compatibility helpers for legacy Redis-backed challenge bookkeeping.

This project now stores durable state in SQLAlchemy models under
``app.database.models``. The historical names below are intentionally resolved
lazily so the module remains importable even when the corresponding tables are
not present in the current build.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import delete, update
from sqlalchemy.exc import IntegrityError


def _lookup_model(model_name: str):
    """Return a SQLAlchemy model class if it exists in the current schema."""
    try:
        from app.database import models as model_module
    except Exception:
        return None
    return getattr(model_module, model_name, None)


async def consume_challenge(db, challenge_id: str, now: int):
    """Delete a single-use challenge if it still exists and has not expired."""
    challenge_model = _lookup_model("Challenge")
    if challenge_model is None:
        return None

    row = (
        await db.execute(
            delete(challenge_model)
            .where(challenge_model.id == challenge_id, challenge_model.expires_at > now)
            .returning(challenge_model.data)
        )
    ).first()
    await db.commit()
    return row[0] if row else None


async def record_nonce(db, sender: str, nonce: str, now: int) -> bool:
    """Persist a nonce only if it has not already been seen."""
    nonce_model = _lookup_model("Nonce")
    if nonce_model is None:
        return True

    try:
        db.add(nonce_model(sender_id=sender, nonce=nonce, seen_at=now))
        await db.commit()
        return True
    except IntegrityError:
        await db.rollback()
        return False


async def increment_otp_attempts(db, key: str) -> None:
    """Increment the OTP counter atomically when the model exists."""
    otp_model = _lookup_model("Otp")
    if otp_model is None:
        return

    await db.execute(
        update(otp_model)
        .where(otp_model.key == key)
        .values(attempts=otp_model.attempts + 1)
    )
    await db.commit()


__all__ = ["consume_challenge", "record_nonce", "increment_otp_attempts"]