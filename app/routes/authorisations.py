import base64
import json
import secrets
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.db import get_db
from app.utility._redis import get_redis_client
from app.log import logger
from app.utility.auth import issue_session, verify_passport, verify_refresh_token, rotate_refresh_token
from app.utility.bans import is_banned
from app.utility.config import settings
from app.utility.invite_pins import consume_pin
from app.utility.limiter import allow_server_entry, get_client_ip

router = APIRouter(prefix="/auth", tags=["authentication"])

CHALLENGE_TTL_SECONDS = 60
ACCESS_EXPIRES_MINUTES = 24 * 60
REFRESH_EXPIRES_MINUTES = 24 * 60 * 7


def b64u_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def b64u_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

class Passport(BaseModel):
    passport: str = Field(..., alias="passport_token", max_length=500)
    user_id: str = Field(..., alias="userId", max_length=40)
    invite_pin: Optional[str] = Field(None, max_length=10)


class ChallengeResponse(BaseModel):
    challenge_id: str
    challenge: str
    expires_in: int


class ChallengeAnswer(BaseModel):
    challenge_id: str = Field(..., max_length=128)
    # Signature of the challenge, made with the user's private key (base64url).
    answer: str = Field(..., max_length=200)


class SignInReturn(BaseModel):
    access_token: str
    refresh_token: str
    expires: int  # seconds


# ---------------------------------------------------------------------------
# Step 1: send passport, get a challenge
# ---------------------------------------------------------------------------

@router.post("/server-entry", response_model=ChallengeResponse)
async def server_entry(
    passport: Passport,
    request: Request,
    redis: Redis = Depends(get_redis_client),
    db: AsyncSession = Depends(get_db),
):
    # On a private server the pin must be presented. It is validated below,
    # after the rate limit, so guessing pins is capped by that limiter too.

    if settings.server_type == "private" and passport.invite_pin is None:
        logger.warning(
            "Server entry rejected request_id=%s reason=invite_required",
            getattr(request.state, "request_id", "unknown"),
        )
        raise HTTPException(status_code=403, detail="Invite pin required")

    # verify_passport raises ValueError for a bad signature or an expired
    # passport; both are a refusal to join, not a server fault, so answer 403
    # instead of letting the exception escape as a 500.
    try:
        payload = verify_passport(passport.passport)
    except ValueError:
        logger.warning(
            "Server entry rejected request_id=%s reason=invalid_passport",
            getattr(request.state, "request_id", "unknown"),
        )
        raise HTTPException(status_code=403, detail="Invalid passport")
    if not payload:
        logger.warning(
            "Server entry rejected request_id=%s reason=empty_passport",
            getattr(request.state, "request_id", "unknown"),
        )
        raise HTTPException(status_code=403, detail="Invalid passport")

    user_id = payload["sub"]
    public_key = payload["pub"]

    # The passport just told us who they are: bounce banned accounts here,
    # before any challenge (and therefore any access token) is ever minted.
    if await is_banned(user_id):
        logger.warning(
            "Server entry rejected request_id=%s reason=banned",
            getattr(request.state, "request_id", "unknown"),
        )
        raise HTTPException(status_code=403, detail="Account banned")

    if passport.user_id == "server_owner":
        raise HTTPException(status_code=403, detail="Invalid passport")
    
    if user_id != passport.user_id:
        logger.warning(
            "Server entry rejected request_id=%s reason=passport_subject_mismatch",
            getattr(request.state, "request_id", "unknown"),
        )
        raise HTTPException(status_code=403, detail="Invalid passport")

    if not await allow_server_entry(redis, user_id, get_client_ip(request)):
        logger.warning(
            "Server entry rejected request_id=%s reason=rate_limited",
            getattr(request.state, "request_id", "unknown"),
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many authentication attempts. Try again later.",
        )

    # The invite pin is checked after the rate limiter, so guessing pins is
    # capped by that budget as well. The response never says why a pin is
    # dead: one generic 403 leaves an attacker guessing between "wrong",
    # "already used", "expired" and "revoked".
    if settings.server_type == "private":
        outcome = await consume_pin(db, passport.invite_pin or "", user_id)
        if outcome != "ok":
            logger.warning(
                "Server entry rejected request_id=%s reason=invite_pin_rejected outcome=%s",
                getattr(request.state, "request_id", "unknown"),
                outcome,
            )
            raise HTTPException(status_code=403, detail="Invalid invite pin")

    challenge_id = b64u_encode(secrets.token_bytes(32))
    challenge = secrets.token_bytes(32)

    await redis.set(
        f"null:auth:challenge:{challenge_id}",
        json.dumps(
            {
                "challenge": b64u_encode(challenge),
                "user_id": user_id,
                "public_key": public_key,
            }
        ),
        ex=CHALLENGE_TTL_SECONDS,
        nx=True,
    )
    logger.info(
        "Server entry challenge issued request_id=%s",
        getattr(request.state, "request_id", "unknown"),
    )

    return ChallengeResponse(
        challenge_id=challenge_id,
        challenge=b64u_encode(challenge),
        expires_in=CHALLENGE_TTL_SECONDS,
    )


# ---------------------------------------------------------------------------
# Step 2: send back the signed challenge, get tokens
# ---------------------------------------------------------------------------

@router.post("/server-challenge", response_model=SignInReturn)
async def server_challenge(
    body: ChallengeAnswer,
    request: Request,
    redis: Redis = Depends(get_redis_client),
):
    # GETDEL: fetch and delete in one step, so a challenge works only once.
    stored = await redis.getdel(f"null:auth:challenge:{body.challenge_id}")
    if stored is None:
        logger.warning(
            "Server challenge rejected request_id=%s reason=missing_or_expired",
            getattr(request.state, "request_id", "unknown"),
        )
        raise HTTPException(status_code=401, detail="Invalid or expired challenge")

    try:
        data = json.loads(stored)
        challenge = b64u_decode(data["challenge"])
        user_id = data["user_id"]
        public_key = Ed25519PublicKey.from_public_bytes(
            b64u_decode(data["public_key"])
        )
        public_key.verify(b64u_decode(body.answer), challenge)
    except (InvalidSignature, KeyError, ValueError, TypeError):
        logger.warning(
            "Server challenge rejected request_id=%s reason=invalid_answer",
            getattr(request.state, "request_id", "unknown"),
        )
        raise HTTPException(status_code=401, detail="Invalid answer")

    session = await issue_session(
        user_id,
        access_expires_minutes=ACCESS_EXPIRES_MINUTES,
        refresh_expires_minutes=REFRESH_EXPIRES_MINUTES,
    )
    logger.info(
        "Server challenge accepted request_id=%s session_issued=true",
        getattr(request.state, "request_id", "unknown"),
    )

    return SignInReturn(
        access_token=session["access_token"],
        refresh_token=session["refresh_token"],
        expires=ACCESS_EXPIRES_MINUTES * 60,
    )


@router.post("/refresh", response_model=SignInReturn)
async def refresh(
    refresh: dict = Depends(verify_refresh_token),
):
    """Rotate a refresh token into a fresh access/refresh pair.

    Send the current refresh token as the bearer. Rotation is single-use:
    reuse of a consumed token is treated as theft and revokes the session.

    The refresh token TTL is 7 days (configured via REFRESH_EXPIRES_MINUTES).
    Returns new access_token + new refresh_token.
    """
    if refresh.get("stype") == "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Use /auth/admin_refresh for admin sessions",
        )
    session = await rotate_refresh_token(refresh)
    return SignInReturn(
        access_token=session["access_token"],
        refresh_token=session["refresh_token"],
        expires=ACCESS_EXPIRES_MINUTES * 60,
    )