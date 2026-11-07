# Admin surface.
#
# The admin is not a user: /admin/admin_login verifies the ADMIN_USERNAME /
# ADMIN_PASSWORD env credentials and mints a short-lived admin access token
# plus a refresh token. Every other admin route demands the access token
# via require_admin_auth (user access tokens are rejected), and
# /admin/admin_refresh rotates the refresh token without re-entering the
# credentials.
#
# What the admin can do here:
#   - inspect totals: live updates, per-category counts, media split
#   - list reported posts, with the reported post attached
#   - post updates of their own (as the reserved id "server_owner")
#   - ban/unban accounts: the ban is written to the DB (durable record) and
#     mirrored into a Redis set that server-entry bounces against
#     (see app.utility.bans)
#   - create/revoke invite pins for private servers (permanent or single-use;
#     see app.utility.invite_pins). The plaintext pin leaves the server
#     exactly once, in the create response.
import os, hmac, time
from typing import Literal, Optional

from fastapi import APIRouter, HTTPException, Query, status, Depends
from pydantic import BaseModel, Field
from redis.asyncio import Redis
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.db import get_db
from app.database.models import InvitePin as InvitePinRow
from app.database.models import ReportPost as ReportPostRow
from app.database.models import Update, UpdateCategory
from app.models.updates import UpdatesResponse, updatesModel
from app.routes.message import online_count
from app.routes.updates import _create_update, _live, expiration
from app.utility._redis import get_redis_client
from app.utility.auth import (
    issue_session,
    require_admin_auth,
    require_jwe_auth,
    rotate_refresh_token,
    verify_refresh_token,
)
from app.utility.bans import ban_user, list_bans, unban_user
from app.utility.invite_pins import create_pin, list_pins, revoke_pin

router = APIRouter(prefix="/admin", tags=["admin"])
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD")
ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME")

# Reserved poster id for admin posts: server-entry refuses any passport that
# claims this name, so no regular account can collide with it.
_ADMIN_POSTER_ID = "server_owner"

ADMIN_TOKEN_TTL_MINUTES = 60
ADMIN_REFRESH_TTL_MINUTES = 24 * 60


class Admin(BaseModel):
    username: str = Field(..., max_length=64, description="Admin username")
    password: str = Field(..., max_length=128, description="Admin password")


class BanRequest(BaseModel):
    user_id: str = Field(..., max_length=36, description="The account to ban")
    reason: Optional[str] = Field(None, max_length=200, description="Why the account is banned")


class UnbanRequest(BaseModel):
    user_id: str = Field(..., max_length=36, description="The account to unban")


class InvitePinRequest(BaseModel):
    kind: Literal["permanent", "single_use"]
    pin: Optional[str] = Field(
        None,
        max_length=64,
        description="Optional: your own 8-character alphanumeric pin. Leave out to have one generated.",
    )
    expires_in: Optional[int] = Field(
        None,
        ge=60,
        le=60 * 60 * 24 * 365,
        description="Seconds until the pin stops working. Omit for a pin that lives until replaced or revoked.",
    )


class InvitePinRevokeRequest(BaseModel):
    pin_id: str = Field(..., max_length=36, description="The pin to revoke")


def check_password_and_username(password: str, username: str) -> bool:
    if not ADMIN_PASSWORD or not ADMIN_USERNAME:
        return False
    username_ok = hmac.compare_digest(username.encode("utf-8"), ADMIN_USERNAME.encode("utf-8"))
    password_ok = hmac.compare_digest(password.encode("utf-8"), ADMIN_PASSWORD.encode("utf-8"))
    return username_ok and password_ok


@router.post("/admin_login")
async def admin_login(account: Admin):
    """Verify the env credentials and return an admin token pair.

    The access token lasts ADMIN_TOKEN_TTL_MINUTES; the refresh token
    (type admin) is consumed by /admin_refresh to stay signed in without
    re-entering the credentials.
    """
    if not check_password_and_username(account.password, account.username):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Credentials"
        )

    session = await issue_session(
        account.username,
        access_expires_minutes=ADMIN_TOKEN_TTL_MINUTES,
        refresh_expires_minutes=ADMIN_REFRESH_TTL_MINUTES,
        session_type="admin",
    )
    return {
        "access_token": session["access_token"],
        "refresh_token": session["refresh_token"],
        "token_type": "bearer",
        "expires_in": ADMIN_TOKEN_TTL_MINUTES * 60,
        "refresh_expires_in": ADMIN_REFRESH_TTL_MINUTES * 60,
    }


@router.post("/admin_refresh")
async def admin_refresh(
    refresh: dict = Depends(verify_refresh_token),
):
    """Rotate an admin refresh token into a fresh admin access/refresh pair.

    Send the current refresh token as the bearer. Rotation is single-use:
    reuse of a consumed token is treated as theft and revokes the session.
    """
    if refresh.get("stype") != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not an admin session",
        )
    session = await rotate_refresh_token(refresh)
    return {
        "access_token": session["access_token"],
        "refresh_token": session["refresh_token"],
        "token_type": "bearer",
        "expires_in": ADMIN_TOKEN_TTL_MINUTES * 60,
    }


@router.get("/updates/stats")
async def updates_stats(
    admin: dict = Depends(require_admin_auth),
    db: AsyncSession = Depends(get_db),
):
    """Totals for the live update set: count, media split, per-category."""
    now = int(time.time())
    total = (
        await db.execute(select(func.count()).select_from(Update).where(_live(now)))
    ).scalar_one()
    with_media = (
        await db.execute(
            select(func.count())
            .select_from(Update)
            .where(Update.media.is_(True), _live(now))
        )
    ).scalar_one()
    per_category = (
        await db.execute(
            select(UpdateCategory.category, func.count())
            .join(Update, Update.update_id == UpdateCategory.update_id)
            .where(_live(now))
            .group_by(UpdateCategory.category)
        )
    ).all()
    return {
        "total_updates": total,
        "with_media": with_media,
        "without_media": total - with_media,
        "categories": {category: count for category, count in per_category},
    }


@router.get("/reports")
async def reported_updates(
    limit: int = Query(100, ge=1, le=500),
    admin: dict = Depends(require_admin_auth),
    db: AsyncSession = Depends(get_db),
):
    """Every report on file, newest post first, with the reported post attached."""
    result = await db.execute(
        select(ReportPostRow, Update)
        .join(Update, Update.update_id == ReportPostRow.update_id)
        .order_by(Update.seq.desc())
        .limit(limit)
    )
    reports = [
        {
            "update_id": report.update_id,
            "reported_by": report.reporter,
            "category": report.category,
            "report": report.report,
            "post": {
                "user_id": update.user_id,
                "nickname": update.nickname,
                "media": update.media,
                "text": update.text,
            },
        }
        for report, update in result
    ]
    return {"count": len(reports), "reports": reports}


@router.post("/update", response_model=UpdatesResponse)
async def admin_write_update(
    updates: updatesModel,
    admin: dict = Depends(require_admin_auth),
    redis: Redis = Depends(get_redis_client),
    db: AsyncSession = Depends(get_db),
):
    """Post an update as the server."""
    update_id = await _create_update(db, redis, _ADMIN_POSTER_ID, updates)
    return UpdatesResponse(
        update_id=update_id,
        user_id=_ADMIN_POSTER_ID,
        nickname=updates.nickname,
        avatar=updates.avatar or "",
        text=updates.text,
        expires=expiration,
        media=updates.media,
        annotated=False,
    )


@router.post("/ban")
async def ban_account(
    payload: BanRequest,
    admin: dict = Depends(require_admin_auth),
    db: AsyncSession = Depends(get_db),
):
    """Ban an account: DB row for the record, Redis set for the bounce."""
    await ban_user(db, payload.user_id, payload.reason, admin.get("sub", "admin"))
    return {"user_id": payload.user_id, "banned": True}


@router.post("/unban")
async def unban_account(
    payload: UnbanRequest,
    admin: dict = Depends(require_admin_auth),
    db: AsyncSession = Depends(get_db),
):
    removed = await unban_user(db, payload.user_id)
    if not removed:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No ban for that user_id",
        )
    return {"user_id": payload.user_id, "unbanned": True}


@router.get("/bans")
async def ban_list_endpoint(
    admin: dict = Depends(require_admin_auth),
    db: AsyncSession = Depends(get_db),
):
    """The ban list as the DB has it (Redis is a mirror of these user_ids)."""
    rows = await list_bans(db)
    return {
        "count": len(rows),
        "bans": [
            {
                "user_id": row.user_id,
                "reason": row.reason,
                "banned_by": row.banned_by,
                "banned_at": row.banned_at,
            }
            for row in rows
        ],
    }


@router.post("/invite-pin")
async def create_invite_pin(
    payload: InvitePinRequest,
    admin: dict = Depends(require_admin_auth),
    db: AsyncSession = Depends(get_db),
):
    """Mint an invite pin for a private server (see app.utility.invite_pins).

    kind "permanent": the standing pin. Creating a new one quietly revokes
    the previous one, so at most one is live at a time.
    kind "single_use": one redemption, then dead; expires_in (optional, in
    seconds, >= 60) adds a TTL.

    The plaintext pin is returned here and nowhere else — the DB stores only
    its SHA-256 hash, so this response is the only chance to hand it out.
    """
    try:
        row, plaintext = await create_pin(
            db,
            payload.kind,
            created_by=admin.get("sub", "admin"),
            pin=payload.pin,
            expires_in=payload.expires_in,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
        )
    return {
        "pin_id": row.pin_id,
        "pin": plaintext,
        "kind": row.kind,
        "created_at": row.created_at,
        "expires_at": row.expires_at,
    }


@router.get("/invite-pins")
async def invite_pin_list_endpoint(
    limit: int = Query(100, ge=1, le=500),
    admin: dict = Depends(require_admin_auth),
    db: AsyncSession = Depends(get_db),
):
    """Every pin on file, newest first. Only metadata: the pin itself never
    travels again after creation."""
    rows = await list_pins(db, limit)
    return {
        "count": len(rows),
        "pins": [
            {
                "pin_id": row.pin_id,
                "kind": row.kind,
                "created_by": row.created_by,
                "created_at": row.created_at,
                "expires_at": row.expires_at,
                "used_by": row.used_by,
                "used_at": row.used_at,
                "revoked": row.revoked,
            }
            for row in rows
        ],
    }


@router.post("/invite-pin-revoke")
async def revoke_invite_pin(
    payload: InvitePinRevokeRequest,
    admin: dict = Depends(require_admin_auth),
    db: AsyncSession = Depends(get_db),
):
    """Kill a pin by id, in case it leaked or the invite was cancelled."""
    removed = await revoke_pin(db, payload.pin_id)
    if not removed:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No live pin with that pin_id",
        )
    return {"pin_id": payload.pin_id, "revoked": True}


@router.get("/presence/count")
async def presence_count(
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client),
):
    count = await online_count(redis)
    return {"online": count}
