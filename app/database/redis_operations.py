# GETDEL, the single-use challenge. DELETE ... RETURNING works on SQLite 3.35+ and Postgres.
async def consume_challenge(db, challenge_id, now):
    row = (await db.execute(
        delete(Challenge).where(Challenge.id == challenge_id, Challenge.expires_at > now)
        .returning(Challenge.data))).first()
    await db.commit()
    return row[0] if row else None

# ZADD NX, replay protection. The primary key makes it atomic on both databases.
async def record_nonce(db, sender, nonce, now) -> bool:
    try:
        db.add(Nonce(sender_id=sender, nonce=nonce, seen_at=now))
        await db.commit()
        return True
    except IntegrityError:
        await db.rollback()
        return False

# OTP attempt counter. A single atomic UPDATE, so no read-modify-write race.
await db.execute(update(Otp).where(Otp.key == key).values(attempts=Otp.attempts + 1))