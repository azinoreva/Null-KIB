"""Server-rendered, admin-only web console for Null-KIB."""

import hashlib
import hmac
import json
import os
import re
import secrets
import time
from pathlib import Path

from fastapi import APIRouter, Depends, Form, HTTPException, Request, status
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse, Response
from fastapi.security import HTTPAuthorizationCredentials
from fastapi.templating import Jinja2Templates
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.staticfiles import StaticFiles

from app.database.db import get_db
from app.database.models import Update
from app.models.updates import Categories, DeleteUpdate, updatesModel
from app.routes.admin import (
    ADMIN_REFRESH_TTL_MINUTES,
    ADMIN_TOKEN_TTL_MINUTES,
    BanRequest,
    InvitePinRequest,
    InvitePinRevokeRequest,
    UnbanRequest,
    admin_write_update,
    ban_account,
    ban_list_endpoint,
    check_password_and_username,
    create_invite_pin,
    invite_pin_list_endpoint,
    reported_updates,
    revoke_invite_pin,
    unban_account,
    updates_stats,
)
from app.routes.media import UploadRequest, authorize_download, authorize_upload
from app.routes.updates import delete_update
from app.utility._redis import get_redis_client
from app.utility.auth import (
    issue_session,
    require_admin_auth,
    revoke_session,
    rotate_refresh_token,
    verify_refresh_token,
)


router = APIRouter()
_WEB_DIR = Path(__file__).resolve().parent
_TEMPLATE_DIR = _WEB_DIR / "templates"
_STATIC_DIR = _WEB_DIR / "static"
templates = Jinja2Templates(directory=str(_TEMPLATE_DIR))
_SESSION_TTL_SECONDS = ADMIN_REFRESH_TTL_MINUTES * 60
_LOGIN_LIMIT = 8
_LOGIN_WINDOW_SECONDS = 15 * 60


def mount_static(app) -> None:
    app.mount(
        "/console/static",
        StaticFiles(directory=str(_STATIC_DIR)),
        name="console-static",
    )


@router.get("/favicon.ico", include_in_schema=False)
async def favicon() -> FileResponse:
    return FileResponse(_STATIC_DIR / "favicon.ico", media_type="image/x-icon")


def session_signing_key() -> str:
    """Derive a separate cookie-signing key from the configured JWS secret."""
    from app.utility.config import settings

    return hmac.new(
        settings.jwe_secret.encode("utf-8"),
        b"null-kib/admin-console/session-cookie/v1",
        hashlib.sha256,
    ).hexdigest()


def _csrf(request: Request) -> str:
    value = request.session.get("csrf")
    if not isinstance(value, str) or not value:
        value = secrets.token_urlsafe(32)
        request.session["csrf"] = value
    return value


def _check_csrf(request: Request, supplied: str | None) -> None:
    expected = request.session.get("csrf", "")
    if not isinstance(expected, str) or not isinstance(supplied, str):
        raise HTTPException(status_code=403, detail="Invalid form token. Reload and retry.")
    if not hmac.compare_digest(expected, supplied):
        raise HTTPException(status_code=403, detail="Invalid form token. Reload and retry.")


def _harden(response: Response) -> Response:
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; img-src 'self' data: https://6bafef99f614beef636126ad79ea1b2c.eu.r2.cloudflarestorage.com; "
        "media-src 'self' https://6bafef99f614beef636126ad79ea1b2c.eu.r2.cloudflarestorage.com; "
        "connect-src 'self' https://6bafef99f614beef636126ad79ea1b2c.eu.r2.cloudflarestorage.com; "
        "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
    )
    return response


def _render(request: Request, template: str, context: dict, status_code: int = 200):
    return _harden(
        templates.TemplateResponse(
            request=request,
            name=template,
            context={"csrf": _csrf(request), **context},
            status_code=status_code,
        )
    )


def _redirect(url: str, request: Request) -> Response:
    if request.headers.get("HX-Request") == "true":
        return _harden(Response(status_code=200, headers={"HX-Redirect": url}))
    return _harden(RedirectResponse(url, status_code=303))


def _credentials(token: str) -> HTTPAuthorizationCredentials:
    return HTTPAuthorizationCredentials(scheme="Bearer", credentials=token)


async def _redis(request: Request):
    return request.app.state.redis


async def _admin_context(request: Request) -> tuple[dict | None, str | None]:
    """Load the opaque browser session and rotate its admin token if needed."""
    sid = request.session.get("sid")
    if not isinstance(sid, str) or not sid:
        return None, None
    redis = request.app.state.redis
    key = f"webadmin:session:{sid}"
    raw = await redis.get(key)
    if raw is None:
        request.session.clear()
        return None, None
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8")
    try:
        tokens = json.loads(raw)
        access_token = tokens["access_token"]
        refresh_token = tokens["refresh_token"]
    except (TypeError, ValueError, KeyError):
        await redis.delete(key)
        request.session.clear()
        return None, None

    try:
        admin = await require_admin_auth(request, _credentials(access_token))
        return admin, sid
    except HTTPException as exc:
        if exc.status_code != status.HTTP_401_UNAUTHORIZED:
            raise

    try:
        refresh = await verify_refresh_token(_credentials(refresh_token))
        if refresh.get("stype") != "admin":
            raise HTTPException(status_code=401, detail="Invalid admin session")
        rotated = await rotate_refresh_token(refresh)
        await redis.set(key, json.dumps(rotated), ex=_SESSION_TTL_SECONDS)
        admin = await require_admin_auth(request, _credentials(rotated["access_token"]))
        return admin, sid
    except HTTPException:
        await redis.delete(key)
        request.session.clear()
        return None, None


async def _login_rate_limited(request: Request, redis) -> bool:
    host = request.client.host if request.client else "unknown"
    key = f"webadmin:login-limit:{host}"
    count = await redis.incr(key)
    if count == 1:
        await redis.expire(key, _LOGIN_WINDOW_SECONDS)
    return count > _LOGIN_LIMIT


@router.get("/console", response_class=HTMLResponse)
async def dashboard(request: Request, db: AsyncSession = Depends(get_db)):
    admin, _ = await _admin_context(request)
    if admin is None:
        return _redirect("/console/login", request)
    stats = await updates_stats(admin, db)
    return _render(request, "dashboard.html", {"admin": admin, "stats": stats, "active": "dashboard"})


@router.get("/console/login", response_class=HTMLResponse)
async def login_page(request: Request):
    admin, _ = await _admin_context(request)
    if admin is not None:
        return _redirect("/console", request)
    return _render(request, "login.html", {"error": None})


@router.post("/console/login", response_class=HTMLResponse)
async def login(
    request: Request,
    username: str = Form(..., max_length=64),
    password: str = Form(..., max_length=128),
    csrf: str = Form(...),
):
    _check_csrf(request, csrf)
    redis = request.app.state.redis
    if await _login_rate_limited(request, redis):
        return _render(
            request,
            "login.html",
            {"error": "Too many sign-in attempts. Wait 15 minutes and try again."},
            status_code=429,
        )
    if not check_password_and_username(password, username):
        return _render(
            request,
            "login.html",
            {"error": "Those credentials were not accepted."},
            status_code=401,
        )

    session = await issue_session(
        username,
        access_expires_minutes=ADMIN_TOKEN_TTL_MINUTES,
        refresh_expires_minutes=ADMIN_REFRESH_TTL_MINUTES,
        session_type="admin",
    )
    sid = secrets.token_urlsafe(32)
    await redis.set(
        f"webadmin:session:{sid}",
        json.dumps(session),
        ex=_SESSION_TTL_SECONDS,
    )
    await redis.delete(f"webadmin:login-limit:{request.client.host if request.client else 'unknown'}")
    request.session.clear()
    request.session.update({"sid": sid, "csrf": secrets.token_urlsafe(32)})
    return _redirect("/console", request)


@router.post("/console/logout")
async def logout(request: Request, csrf: str = Form(...)):
    _check_csrf(request, csrf)
    admin, sid = await _admin_context(request)
    if admin is not None:
        await revoke_session(admin)
    if sid:
        await request.app.state.redis.delete(f"webadmin:session:{sid}")
    request.session.clear()
    return _redirect("/console/login", request)


@router.get("/console/reports", response_class=HTMLResponse)
async def reports_page(request: Request, db: AsyncSession = Depends(get_db)):
    admin, _ = await _admin_context(request)
    if admin is None:
        return _redirect("/console/login", request)
    data = await reported_updates(limit=100, admin=admin, db=db)
    return _render(request, "reports.html", {"admin": admin, "reports": data["reports"], "active": "reports"})


@router.post("/console/reports/{update_id}/remove")
async def remove_reported_post(
    update_id: str,
    request: Request,
    csrf: str = Form(...),
    db: AsyncSession = Depends(get_db),
):
    _check_csrf(request, csrf)
    admin, _ = await _admin_context(request)
    if admin is None:
        return _redirect("/console/login", request)
    await delete_update(
        payload=DeleteUpdate(update_id=update_id),
        caller=admin,
        redis=request.app.state.redis,
        db=db,
    )
    return _redirect("/console/reports", request)


@router.get("/console/bans", response_class=HTMLResponse)
async def bans_page(request: Request, db: AsyncSession = Depends(get_db)):
    admin, _ = await _admin_context(request)
    if admin is None:
        return _redirect("/console/login", request)
    data = await ban_list_endpoint(admin=admin, db=db)
    return _render(request, "bans.html", {"admin": admin, "bans": data["bans"], "active": "bans"})


@router.post("/console/bans")
async def add_ban(
    request: Request,
    user_id: str = Form(..., max_length=36),
    reason: str = Form("", max_length=200),
    csrf: str = Form(...),
    db: AsyncSession = Depends(get_db),
):
    _check_csrf(request, csrf)
    admin, _ = await _admin_context(request)
    if admin is None:
        return _redirect("/console/login", request)
    await ban_account(
        BanRequest(user_id=user_id.strip(), reason=reason.strip() or None),
        admin=admin,
        db=db,
    )
    return _redirect("/console/bans", request)


@router.post("/console/bans/{user_id}/remove")
async def remove_ban(
    user_id: str,
    request: Request,
    csrf: str = Form(...),
    db: AsyncSession = Depends(get_db),
):
    _check_csrf(request, csrf)
    admin, _ = await _admin_context(request)
    if admin is None:
        return _redirect("/console/login", request)
    await unban_account(UnbanRequest(user_id=user_id), admin=admin, db=db)
    return _redirect("/console/bans", request)


@router.get("/console/invites", response_class=HTMLResponse)
async def invites_page(request: Request, db: AsyncSession = Depends(get_db)):
    admin, sid = await _admin_context(request)
    if admin is None or sid is None:
        return _redirect("/console/login", request)
    data = await invite_pin_list_endpoint(limit=100, admin=admin, db=db)
    flash = await request.app.state.redis.getdel(f"webadmin:flash-pin:{sid}")
    if isinstance(flash, bytes):
        flash = flash.decode("utf-8")
    new_pin = json.loads(flash) if flash else None
    return _render(request, "invites.html", {"admin": admin, "pins": data["pins"], "new_pin": new_pin, "active": "invites"})


@router.post("/console/invites")
async def add_invite(
    request: Request,
    kind: str = Form(...),
    pin: str = Form("", max_length=64),
    expires_in: str = Form(""),
    csrf: str = Form(...),
    db: AsyncSession = Depends(get_db),
):
    _check_csrf(request, csrf)
    admin, sid = await _admin_context(request)
    if admin is None or sid is None:
        return _redirect("/console/login", request)
    try:
        expiry = int(expires_in.strip()) * 3600 if expires_in.strip() else None
        result = await create_invite_pin(
            InvitePinRequest(kind=kind, pin=pin.strip() or None, expires_in=expiry),
            admin=admin,
            db=db,
        )
    except (ValueError, HTTPException) as exc:
        message = exc.detail if isinstance(exc, HTTPException) else str(exc)
        return _render(request, "error.html", {"admin": admin, "message": message, "active": "invites"}, status_code=400)
    await request.app.state.redis.set(
        f"webadmin:flash-pin:{sid}",
        json.dumps(result),
        ex=120,
    )
    return _redirect("/console/invites", request)


@router.post("/console/invites/{pin_id}/revoke")
async def remove_invite(
    pin_id: str,
    request: Request,
    csrf: str = Form(...),
    db: AsyncSession = Depends(get_db),
):
    _check_csrf(request, csrf)
    admin, _ = await _admin_context(request)
    if admin is None:
        return _redirect("/console/login", request)
    await revoke_invite_pin(InvitePinRevokeRequest(pin_id=pin_id), admin=admin, db=db)
    return _redirect("/console/invites", request)


@router.get("/console/publish", response_class=HTMLResponse)
async def publish_page(request: Request):
    admin, _ = await _admin_context(request)
    if admin is None:
        return _redirect("/console/login", request)
    return _render(
        request,
        "publish.html",
        {"admin": admin, "active": "publish"},
    )


@router.post("/console/media/authorize")
async def console_media_authorize(
    body: UploadRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Composer upload grant for the signed-in admin.

    /api/authorizations needs a user bearer token, which the console session
    does not carry. This runs the same grant logic under the admin's identity.
    """
    _check_csrf(request, request.headers.get("X-CSRF-Token"))
    admin, _ = await _admin_context(request)
    if admin is None:
        raise HTTPException(status_code=401, detail="Sign in again to attach media")
    return await authorize_upload(
        body,
        user={"sub": admin["sub"]},
        db=db,
        redis=request.app.state.redis,
    )


@router.get("/console/media/{object_id}/download")
async def console_media_download(
    object_id: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    admin, _ = await _admin_context(request)
    if admin is None:
        raise HTTPException(status_code=401, detail="Sign in again to attach media")
    return await authorize_download(object_id, user={"sub": admin["sub"]}, db=db)


_MEDIA_MARKER_RE = re.compile(r"!\*[a-z]+\[[^\]]+\]\*!", re.IGNORECASE)
_HASHTAG_RE = re.compile(r"(?<!\S)#(\S{1,20})(?=\s|$)")


def _extract_hashtags(text: str) -> str | None:
    """Collect #tags from the post body: '#' up to the next space, max 20 chars.

    Media markers are removed first so URL-ish parts never produce tags.
    Tags longer than 20 characters are ignored. Stored comma-separated, no '#'.
    """
    body = _MEDIA_MARKER_RE.sub(" ", text)
    tags: list[str] = []
    for match in _HASHTAG_RE.finditer(body):
        tag = match.group(1)
        if tag not in tags:
            tags.append(tag)
    return ",".join(tags)[:300] or None


@router.post("/console/publish")
async def publish_update(
    request: Request,
    nickname: str = Form(..., max_length=15),
    text: str = Form(..., max_length=10000),
    media: bool = Form(False),
    csrf: str = Form(...),
    db: AsyncSession = Depends(get_db),
):
    import logging
    logger = logging.getLogger('publish')
    try:
        logger.info("Publish request received")
        _check_csrf(request, csrf)
        admin, _ = await _admin_context(request)
        if admin is None:
            return _redirect("/console/login", request)
        out_text = text.strip()
        out_text = out_text[:10000]
        payload = updatesModel(
            nickname=nickname.strip(),
            text=out_text,
            media=media,
            categories=[],
            hashtag=_extract_hashtags(out_text),
        )
        result = await admin_write_update(payload, admin=admin, db=db)
        logger.info(f"Publish successful, update_id={result.update_id}")
        return _render(request, "published.html", {"admin": admin, "result": result, "active": "publish"})
    except Exception as e:
        logger.error(f"Publish error: {str(e)}", exc_info=True)
        raise


@router.get("/console/updates", response_class=HTMLResponse)
async def updates_page(request: Request, db: AsyncSession = Depends(get_db)):
    admin, _ = await _admin_context(request)
    if admin is None:
        return _redirect("/console/login", request)
    now = int(time.time())
    result = await db.execute(
        select(Update)
        .where(Update.expires_at > now)
        .order_by(Update.seq.desc())
        .limit(100)
    )
    rows = list(result.scalars())
    updates = [
        {
            "update_id": row.update_id,
            "seq": row.seq,
            "nickname": row.nickname,
            "user_id": row.user_id,
            "text": row.text,
            "media": row.media,
            "categories": [],
        }
        for row in rows
    ]
    return _render(
        request,
        "updates.html",
        {"admin": admin, "updates": updates, "active": "updates"},
    )
