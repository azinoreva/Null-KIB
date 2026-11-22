"""Server-rendered, admin-only web console for Null-KIB."""

import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path

from fastapi import APIRouter, Depends, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.security import HTTPAuthorizationCredentials
from fastapi.templating import Jinja2Templates
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.staticfiles import StaticFiles

from app.database.db import get_db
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
        "style-src 'self'; img-src 'self' data:; connect-src 'self'; "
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
        expiry = int(expires_in) if expires_in.strip() else None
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


# Five publish-page groups that section the flat Categories enum. Every
# Categories entry belongs to exactly one group (all 78 covered).
_PUBLISH_CATEGORY_GROUPS: list[tuple[str, str, tuple[Categories, ...]]] = [
    ("news", "News & Current Affairs", (
        Categories.politics, Categories.government, Categories.law, Categories.news,
        Categories.world, Categories.local, Categories.crime, Categories.weather,
        Categories.disaster,
    )),
    ("business", "Business & Economy", (
        Categories.business, Categories.finance, Categories.investing, Categories.crypto,
        Categories.markets, Categories.startups, Categories.economy, Categories.real_estate,
        Categories.jobs, Categories.career,
    )),
    ("tech", "Tech & Science", (
        Categories.technology, Categories.gadgets, Categories.ai, Categories.software,
        Categories.cybersecurity, Categories.science, Categories.space,
        Categories.environment, Categories.climate,
    )),
    ("health", "Health & Lifestyle", (
        Categories.health, Categories.medicine, Categories.nutrition, Categories.fitness,
        Categories.wellness, Categories.mental_health, Categories.parenting,
        Categories.relationships, Categories.lifestyle,
    )),
    ("culture", "Culture & Society", (
        Categories.education, Categories.academic, Categories.learning, Categories.books,
        Categories.languages, Categories.study, Categories.entertainment, Categories.movies,
        Categories.tv, Categories.music, Categories.art, Categories.theater,
        Categories.celebrity, Categories.pop_culture, Categories.sports, Categories.football,
        Categories.basketball, Categories.soccer, Categories.tennis, Categories.motorsports,
        Categories.esports, Categories.gaming, Categories.travel, Categories.food,
        Categories.cooking, Categories.drinks, Categories.fashion, Categories.beauty,
        Categories.home_garden, Categories.diy, Categories.automotive, Categories.pets,
        Categories.animals, Categories.hobbies, Categories.photography, Categories.religion,
        Categories.spirituality, Categories.social, Categories.community, Categories.activism,
        Categories.history,
    )),
]


def _publish_all_categories() -> list[Categories]:
    return [c for _, _, cats in _PUBLISH_CATEGORY_GROUPS for c in cats]


@router.get("/console/publish", response_class=HTMLResponse)
async def publish_page(request: Request):
    admin, _ = await _admin_context(request)
    if admin is None:
        return _redirect("/console/login", request)
    return _render(
        request,
        "publish.html",
        {
            "admin": admin,
            "category_groups": _PUBLISH_CATEGORY_GROUPS,
            "all_categories": _publish_all_categories(),
            "active": "publish",
        },
    )


@router.post("/console/publish")
async def publish_update(
    request: Request,
    nickname: str = Form(..., max_length=15),
    text: str = Form(..., max_length=10000),
    media_type: str = Form("", max_length=10),
    link: str = Form("", max_length=2000),
    categories: list[str] = Form([]),
    hashtag: str = Form("", max_length=300),
    csrf: str = Form(...),
    db: AsyncSession = Depends(get_db),
):
    _check_csrf(request, csrf)
    admin, _ = await _admin_context(request)
    if admin is None:
        return _redirect("/console/login", request)
    mt = media_type.strip().lower()
    if mt not in ("", "video", "image", "audio"):
        mt = ""
    out_text = text.strip()
    link_url = link.strip()
    if link_url:
        out_text = f"{out_text}\n{link_url}" if out_text else link_url
    out_text = out_text[:10000]
    payload = updatesModel(
        nickname=nickname.strip(),
        text=out_text,
        media=bool(mt),
        categories=categories,
        hashtag=hashtag.strip() or None,
    )
    result = await admin_write_update(payload, admin=admin, db=db)
    return _render(request, "published.html", {"admin": admin, "result": result, "active": "publish"})
