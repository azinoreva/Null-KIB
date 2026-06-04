from pydantic import root_validator

from fastapi import APIRouter, HTTPException, status, Depends
from typing import Optional

from fastapi import APIRouter, HTTPException, status, Depends
from typing import Optional
from uuid import UUID
import time
from app.utility.auth import create_access_token
from app.utility._redis import get_redis_client
from redis.asyncio import Redis

router = APIRouter()
class RefreshTokenReturn(BaseModel):
    token: str
    refresh_token: str
    expires_at: int
    user_id: str

@router.post("/refresh-token", status_code=status.HTTP_200_OK)
async def refresh_token(
    refresh_token: dict = Depends(require_jwe_refresh_token),
    redis: Redis = Depends(get_redis_client)
):
    user_id = refresh_token.get("sub")
    roles = refresh_token.get("roles")
    if not user_id or not roles:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token")
    
    # Do complex checks and security here such as checking for token revocation, user status, etc. For now we just verify the token is valid and not expired.
    # In a real implementation, you would also want to check if the token has been revoked

    # Add old jti to revocation list in Redis with expiration matching the token's remaining time
    jti = refresh_token.get("jti")
    await redis.set(f"revoked_token:{jti}", "true", ex=refresh_token.get("exp") - int(time.time()))
    # Create new access token and refresh token
    expiry_minutes = 24 * 3600  # 24 hours
    long_expiry_minutes = 15 * 24 * 3600  # 15 days
    new_refresh_token = await create_refresh_token(subject=user_id, roles=roles, redis=redis, expires_minutes=long_expiry_minutes)
    new_access_token = create_access_token(subject=user_id, roles=roles, expires_minutes=expiry_minutes)

    return {
        "token": new_access_token,
        "refresh_token": new_refresh_token,
        "expiry_minutes": expiry_minutes,
        "user_id": user_id
    }


@router.post("/logout-refresh-token", status_code=status.HTTP_200_OK)
async def refresh_token(
    refresh_token: dict = Depends(require_jwe_refresh_token),
    redis: Redis = Depends(get_redis_client)
):
    jti = refresh_token.get("jti")
    if not jti:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid refresh token")
    # Add jti to revocation list in Redis with expiration matching the token's remaining time
    await redis.set(f"revoked_token:{jti}", "true", ex=refresh_token.get("exp") - int(time.time()))
    
    return {"message": "Refresh token successfully logged out"}
