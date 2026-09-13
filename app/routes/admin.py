# To reduce surface of attack. Admins can only view things but not do things. For instance, they can't kick out a user. However they can have 3 prime accounts. These accounts can be 1. Anotator   2. inviter account - Keeping invitation to purely on invite. They can also give other users ability to be prime users. But from the server there is no control. Kicking out members of the server is not allowed, rather a block list can be injected from environment variables.
import os, asyncio
from typing import Optional
from fastapi import APIRouter, HTTPException, status, Depends, Request
from pydantic import BaseModel, Field
from app.utility._redis import get_redis_client
from redis.asyncio import Redis
from enum import Enum
from app.utility.auth import require_jwe_auth
from app.routes.message import online_count
from fastapi.responses import StreamingResponse
from starlette.status import HTTP_403_FORBIDDEN

router = APIRouter(prefix="/admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD")
ADMIN_USERNAME  = os.environ.get("ADMIN_USERNAME")

class Admin(BaseModel):
    username: str = Field(..., max_length=64, description="Admin username")
    password: str = Field(..., max_length=128, description="Admin password")

def check_password_and_username(password: str, username: str):
    if password == ADMIN_PASSWORD and username == ADMIN_USERNAME:
        return True
    return False

@router.post("/admin_login")
async def admin_view_stats(
    account: Admin,
    redis_client: Redis = Depends(get_redis_client)
):
    if not check_password_and_username(account.password, account.username):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Credentials"
        )
    
    


@router.get("/presence/count")
async def presence_count(
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client),
):
    count = await online_count(redis)
    return {"online": count}