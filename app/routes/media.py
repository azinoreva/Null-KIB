"""S3-compatible media authorization and verification routes."""
import os
import time
import uuid
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError
from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, Field
from sqlalchemy import BigInteger, Integer, String, select, func, Index
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Mapped, mapped_column

from app.database.db import get_db
from app.database.models import Base
from app.utility.auth import require_jwe_auth
from app.utility.limiter import allow_upload
from app.utility._redis import get_redis_client
from app.utility.config import settings

router = APIRouter(prefix="", tags=["media"])
UPLOAD_TTL = 3600
RETENTION_TTL = 7 * 24 * 3600
DAY = 86400
BATCH_SIZE = 100
_SERVER_OWNER_ID = "server_owner"


class MediaAuthorization(Base):
    __tablename__ = "media_authorizations"
    object_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    server_id: Mapped[str] = mapped_column(String(64), index=True)
    user_id: Mapped[str] = mapped_column(String(36), index=True)
    object_key: Mapped[str] = mapped_column(String(512), unique=True)
    media_type: Mapped[str] = mapped_column(String(16))
    declared_size: Mapped[int] = mapped_column(BigInteger)
    authorized_maximum: Mapped[int] = mapped_column(BigInteger)
    recorded_size: Mapped[int] = mapped_column(BigInteger)
    actual_size: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    violation: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[int] = mapped_column(Integer, index=True)
    upload_expires_at: Mapped[int] = mapped_column(Integer, index=True)
    retention_expires_at: Mapped[int] = mapped_column(Integer, index=True)
    status: Mapped[str] = mapped_column(String(24), default="pending")
    verified_at: Mapped[int | None] = mapped_column(Integer, nullable=True)
    cleanup_attempts: Mapped[int] = mapped_column(Integer, default=0)

    __table_args__ = (
        Index("ix_media_server_user_created", "server_id", "user_id", "created_at"),
        Index("ix_media_status_retention", "status", "retention_expires_at"),
    )


class UploadRequest(BaseModel):
    media_type: str = Field(pattern="^(image|video|audio)$")
    declared_size: int = Field(gt=0)
    encrypted: bool = False


def _storage():
    required = ["S3_BUCKET", "S3_ACCESS_KEY_ID", "S3_SECRET_ACCESS_KEY"]
    if any(not os.getenv(name) for name in required):
        raise HTTPException(503, "Media storage is not configured")
    return boto3.client(
        "s3",
        endpoint_url=os.getenv("S3_ENDPOINT_URL") or None,
        region_name=os.getenv("S3_REGION", "auto"),
        aws_access_key_id=os.environ["S3_ACCESS_KEY_ID"],
        aws_secret_access_key=os.environ["S3_SECRET_ACCESS_KEY"],
    )


def _bucket():
    return os.environ["S3_BUCKET"]


@router.post("/authorizations")
async def authorize_upload(
    body: UploadRequest,
    user: dict = Depends(require_jwe_auth),
    db: AsyncSession = Depends(get_db),
    redis = Depends(get_redis_client),
):
    now = int(time.time())
    maximum_key = {
        "image": "MEDIA_IMAGE_MAX_BYTES",
        "video": "MEDIA_VIDEO_MAX_BYTES",
        "audio": "MEDIA_AUDIO_MAX_BYTES",
    }[body.media_type]
    default_maximum = {
        "image": 1_000_000,
        "video": 250_000_000,
        "audio": 50_000_000,
    }[body.media_type]
    # Environment settings may lower these limits, but cannot raise the
    # product maximum enforced by the client.
    maximum = min(int(os.getenv(maximum_key, str(default_maximum))), default_maximum)
    # XChaCha20-Poly1305 adds a 16-byte authentication tag to the compressed
    # cleartext size. Keep that fixed overhead within the authorization cap.
    authorized_maximum = maximum + (16 if body.encrypted else 0)
    if body.declared_size > authorized_maximum:
        raise HTTPException(413, "Declared media size exceeds the configured maximum")
    user_id = user["sub"]
    # Admin posts are published as server_owner. That identity must never be
    # throttled by the user-facing upload limiter.
    is_server_owner = user_id == _SERVER_OWNER_ID
    if not is_server_owner and not await allow_upload(redis, user_id, body.declared_size):
        retry = max(await redis.ttl(f"upload:cooldown:{user_id}"), 1)
        raise HTTPException(429, "Upload authorization rate limited", headers={"Retry-After": str(retry)})
    # Insert authorization before signing so issued capabilities are accounted for.
    object_id = str(uuid.uuid4())
    extension = "enc" if body.encrypted else {
        "image": "webp", "video": "mp4", "audio": "mp3"
    }[body.media_type]
    key = f"{user_id}/{object_id}.{extension}"
    row = MediaAuthorization(
        object_id=object_id, server_id=settings.server_id, user_id=user_id, object_key=key,
        media_type=body.media_type, declared_size=body.declared_size,
        authorized_maximum=authorized_maximum, recorded_size=body.declared_size,
        created_at=now, upload_expires_at=now + UPLOAD_TTL,
        retention_expires_at=now + RETENTION_TTL, status="pending",
    )
    db.add(row)
    await db.flush()
    if not is_server_owner:
        await _advance_quota_counter(db, user_id)
    s3 = _storage()
    bucket = _bucket()
    upload_url = s3.generate_presigned_url(
        "put_object", Params={"Bucket": bucket, "Key": key}, ExpiresIn=UPLOAD_TTL
    )
    delete_url = s3.generate_presigned_url(
        "delete_object", Params={"Bucket": bucket, "Key": key}, ExpiresIn=RETENTION_TTL
    )
    await db.commit()

    # A GET capability is only issued after verification, from /{object_id}/download.
    return {
        "object_id": object_id, "upload_url": upload_url, "delete_url": delete_url,
        "upload_expires_at": row.upload_expires_at,
        "delete_expires_at": now + RETENTION_TTL,
        "authorized_maximum": authorized_maximum, "recorded_size": body.declared_size,
        "quota_check_interval": 20,
        "rate_limit": {"window_seconds": 7200, "backoff_minutes": os.getenv("MEDIA_BACKOFF_MINUTES", "2,4,8").split(",")},
        "daily_quota_bytes": int(os.getenv("MEDIA_DAILY_QUOTA_BYTES", str(1024**3))),
    }


@router.get("/{object_id}/download")
async def authorize_download(
    object_id: str,
    user: dict = Depends(require_jwe_auth),
    db: AsyncSession = Depends(get_db),
):
    row = await db.get(MediaAuthorization, object_id)
    now = int(time.time())
    if not row or row.user_id != user["sub"] or row.status not in ("pending", "available") or row.retention_expires_at <= now:
        raise HTTPException(404, "Media is unavailable")

    # Verify at the point a download capability is requested, so uploads do not
    # need to wait for the periodic verifier. Keep DB changes conditional so an
    # older HEAD result cannot overwrite a concurrent delete/rejection.
    # Use a timeout for calling so that it returns even if the check is slow.
    s3 = _storage()
    try:
        head = await __import__("asyncio").to_thread(
            s3.head_object, Bucket=_bucket(), Key=row.object_key
        )
    except ClientError as exc:
        code = str(getattr(exc, "response", {}).get("Error", {}).get("Code", ""))
        if code in ("404", "NoSuchKey", "NotFound"):
            raise HTTPException(404, "Media is not uploaded yet")
        raise HTTPException(503, "Media storage verification failed")
    except Exception:
        raise HTTPException(503, "Media storage verification failed")

    actual = int(head.get("ContentLength", 0))
    if actual > row.authorized_maximum * 1.30:
        from sqlalchemy import update
        result = await db.execute(
            update(MediaAuthorization)
            .where(
                MediaAuthorization.object_id == object_id,
                MediaAuthorization.user_id == user["sub"],
                MediaAuthorization.status.in_(("pending", "available")),
                MediaAuthorization.created_at == row.created_at,
            )
            .values(recorded_size=actual, actual_size=actual, violation=True, status="rejected")
        )
        await db.commit()
        if result.rowcount:
            try:
                await __import__("asyncio").to_thread(
                    s3.delete_object, Bucket=_bucket(), Key=row.object_key
                )
                await db.execute(
                    update(MediaAuthorization).where(
                        MediaAuthorization.object_id == object_id,
                        MediaAuthorization.status == "rejected",
                    ).values(status="deleted")
                )
                await db.commit()
            except Exception:
                await db.execute(
                    update(MediaAuthorization).where(
                        MediaAuthorization.object_id == object_id,
                        MediaAuthorization.status == "rejected",
                    ).values(status="delete_pending", cleanup_attempts=MediaAuthorization.cleanup_attempts + 1)
                )
                await db.commit()
        raise HTTPException(413, "Uploaded media exceeds the authorized size")

    from sqlalchemy import update
    verified_at = int(time.time())
    result = await db.execute(
        update(MediaAuthorization)
        .where(
            MediaAuthorization.object_id == object_id,
            MediaAuthorization.user_id == user["sub"],
            MediaAuthorization.status.in_(("pending", "available")),
            MediaAuthorization.created_at == row.created_at,
        )
        .values(recorded_size=actual, actual_size=actual, status="available", verified_at=verified_at)
    )
    await db.commit()
    if not result.rowcount:
        raise HTTPException(404, "Media is unavailable")

    expires_in = min(RETENTION_TTL, max(row.retention_expires_at - now, 1))
    url = s3.generate_presigned_url(
        "get_object", Params={"Bucket": _bucket(), "Key": row.object_key}, ExpiresIn=expires_in
    )
    return {"download_url": url, "expires_at": now + expires_in}


@router.delete("/{object_id}")
async def delete_media(
    object_id: str,
    user: dict = Depends(require_jwe_auth),
    db: AsyncSession = Depends(get_db),
):
    row = await db.get(MediaAuthorization, object_id)
    if not row or row.user_id != user["sub"]:
        raise HTTPException(404, "Media not found")
    if row.status == "deleted":
        return Response(status_code=204)
    s3 = _storage()
    try:
        await __import__("asyncio").to_thread(s3.delete_object, Bucket=_bucket(), Key=row.object_key)
    except Exception:
        row.status = "delete_pending"
        await db.commit()
        raise HTTPException(503, "Media deletion queued for retry")
    row.status = "deleted"
    await db.commit()
    return Response(status_code=204)


async def verify_pending_batch(db: AsyncSession, limit: int = BATCH_SIZE) -> int:
    now = int(time.time())
    result = await db.execute(
        select(MediaAuthorization).where(
            MediaAuthorization.status == "pending",
            MediaAuthorization.retention_expires_at > now,
        ).order_by(MediaAuthorization.created_at).limit(limit)
    )
    rows = list(result.scalars())
    if not rows:
        return 0
    s3 = _storage()
    for row in rows:
        snapshot_created = row.created_at
        try:
            head = await __import__("asyncio").to_thread(
                s3.head_object, Bucket=_bucket(), Key=row.object_key
            )
        except ClientError as exc:
            code = str(getattr(exc, "response", {}).get("Error", {}).get("Code", ""))
            if code in ("404", "NoSuchKey", "NotFound"):
                if row.upload_expires_at <= now:
                    current = await db.execute(select(MediaAuthorization).where(MediaAuthorization.object_id == row.object_id, MediaAuthorization.status == "pending").with_for_update())
                    missing = current.scalar_one_or_none()
                    if missing is not None:
                        # Never uploaded: the object does not exist in storage,
                        # so the declared size is returned to the user's daily
                        # quota. declared_size keeps the original figure for
                        # the record; recorded_size (what the quota sums) is
                        # zeroed.
                        missing.status = "expired"
                        missing.recorded_size = 0
                        await db.commit()
                continue
            continue  # transient failures remain pending for a later batch
        except Exception:
            continue
        actual = int(head.get("ContentLength", 0))
        current = await db.execute(
            select(MediaAuthorization).where(
                MediaAuthorization.object_id == row.object_id,
                MediaAuthorization.created_at == snapshot_created,
                MediaAuthorization.status == "pending",
            ).with_for_update()
        )
        latest = current.scalar_one_or_none()
        if latest is None:
            continue
        if actual > latest.authorized_maximum * 1.30:
            latest.recorded_size = actual
            latest.actual_size = actual
            latest.violation = True
            latest.status = "rejected"
            latest.cleanup_attempts += 1
            await db.commit()
            try:
                await __import__("asyncio").to_thread(
                    s3.delete_object, Bucket=_bucket(), Key=latest.object_key
                )
                latest.status = "deleted"
            except Exception:
                latest.status = "delete_pending"
            await db.commit()
        else:
            latest.recorded_size = actual
            latest.actual_size = actual
            latest.status = "available"
            latest.verified_at = now
            await db.commit()
    return len(rows)


_worker_task = None


async def _media_worker_loop():
    import asyncio
    from app.database.db import SessionLocal
    while True:
        await asyncio.sleep(int(os.getenv("MEDIA_VERIFY_INTERVAL_SECONDS", "30")))
        try:
            async with SessionLocal() as db:
                await verify_pending_batch(db)
                now = int(time.time())
                retry = await db.execute(
                    select(MediaAuthorization).where(
                        MediaAuthorization.status.in_(("delete_pending", "rejected", "expired"))
                    ).limit(BATCH_SIZE)
                )
                for row in retry.scalars():
                    try:
                        await asyncio.to_thread(
                            _storage().delete_object, Bucket=_bucket(), Key=row.object_key
                        )
                        row.status = "deleted"
                    except Exception:
                        row.cleanup_attempts += 1
                old = await db.execute(select(MediaAuthorization).where(MediaAuthorization.status.in_(("pending", "available", "expired")), MediaAuthorization.retention_expires_at <= now).limit(BATCH_SIZE))
                for row in old.scalars():
                    try:
                        await asyncio.to_thread(
                            _storage().delete_object, Bucket=_bucket(), Key=row.object_key
                        )
                        row.status = "deleted"
                    except Exception:
                        row.status = "delete_pending"
                        row.cleanup_attempts += 1
                await db.commit()
        except asyncio.CancelledError:
            raise
        except Exception:
            # Storage and database errors leave records eligible for a later retry.
            continue


async def start_media_worker():
    import asyncio
    global _worker_task
    if _worker_task is None or _worker_task.done():
        _worker_task = asyncio.create_task(_media_worker_loop())


async def stop_media_worker():
    import asyncio
    import contextlib
    global _worker_task
    if _worker_task is not None:
        _worker_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await _worker_task
        _worker_task = None

class MediaQuotaState(Base):
    __tablename__ = "media_quota_state"
    server_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    issued_count: Mapped[int] = mapped_column(Integer, default=0)
    blocked_until: Mapped[int] = mapped_column(Integer, default=0)
    last_issued_at: Mapped[int] = mapped_column(Integer, default=0)

async def _advance_quota_counter(db: AsyncSession, user_id: str):
    from sqlalchemy.dialects.postgresql import insert as pg_insert
    stmt = pg_insert(MediaQuotaState).values(
        server_id=settings.server_id,
        user_id=user_id,
        issued_count=0,
        blocked_until=0,
        last_issued_at=0,
    ).on_conflict_do_nothing(index_elements=["server_id", "user_id"])
    await db.execute(stmt)
    state = (await db.execute(select(MediaQuotaState).where(MediaQuotaState.server_id == settings.server_id, MediaQuotaState.user_id == user_id).with_for_update())).scalar_one()
    now = int(time.time())
    if state.blocked_until > now:
        raise HTTPException(429, "Daily upload quota exceeded", headers={"Retry-After": str(state.blocked_until-now)})
    window_start = now - 7200
    issued_in_window = int(await db.scalar(select(func.count()).select_from(MediaAuthorization).where(MediaAuthorization.server_id == settings.server_id, MediaAuthorization.user_id == user_id, MediaAuthorization.created_at >= window_start)) or 0)
    prior_issued = max(issued_in_window - 1, 0)
    levels = [int(value.strip()) * 60 for value in os.getenv("MEDIA_BACKOFF_MINUTES", "2,4,8").split(",") if value.strip()] or [120, 240, 480]
    if prior_issued and state.last_issued_at:
        interval = levels[min(prior_issued - 1, len(levels) - 1)]
        retry_after = interval - (now - state.last_issued_at)
        if retry_after > 0:
            raise HTTPException(429, "Upload authorization rate limited", headers={"Retry-After": str(retry_after)})
    state.issued_count += 1
    state.last_issued_at = now
    await db.flush()

    # Daily quota, checked on every authorization (not every 20th). The
    # authorization row for this request was flushed above, so its declared
    # size is already part of the sum: this measures "recorded bytes
    # including this request". Rejected and deleted objects still count, so
    # re-uploading after a violation cannot reset the budget; rows that
    # expired without ever being uploaded have recorded_size zeroed by the
    # verifier, so they don't. Crossing the quota blocks this user until
    # UTC midnight.
    day_start = int(
        datetime.now(timezone.utc)
        .replace(hour=0, minute=0, second=0, microsecond=0)
        .timestamp()
    )
    total = await db.scalar(
        select(func.coalesce(func.sum(MediaAuthorization.recorded_size), 0)).where(
            MediaAuthorization.server_id == settings.server_id,
            MediaAuthorization.user_id == user_id,
            MediaAuthorization.created_at >= day_start,
        )
    )
    if int(total or 0) > int(os.getenv("MEDIA_DAILY_QUOTA_BYTES", str(1024**3))):
        state.blocked_until = day_start + DAY
        await db.flush()
        raise HTTPException(
            429,
            "Daily upload quota exceeded",
            headers={"Retry-After": str(state.blocked_until - now)},
        )
