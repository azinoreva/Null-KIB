# In this module the user can make transfers of audio and video files as well as 
# Routes include: 
# 1. Send media  - This only gives you a signed url 
# 2. Check for quota and list of signed documents. 


from fastapi import APIRouter, HTTPException, status, Header, Depends
from app.models.user import UserCreate, UserSignUp
from app.utility.auth import create_access_token, require_jwe_auth, verify_invitation_token, _invitation_signed_token, create_encrypted_token, decrypt_token, create_refresh_token, verify_refresh_token, contains_token
from uuid import uuid4
from pydantic import BaseModel, Field
from app.utility._redis import get_redis_client
from redis.asyncio import Redis
from enum import Enum


router = APIRouter()

# the user must have quota. Daily quota of 5 invites.  
class MediaType(str, Enum):
    AUDIO = "audio"
    VIDEO = "video"
    IMAGE = "image"

# We listen to their size and bounce it if it is more than the allowed limit. In the application the files are splitted and sent if it exceeds. This is an auto reject portal. However sizes are checked and the 
class MediaSend(BaseModel):
    media_type: MediaType
    size: int
class MediaSendResponse(BaseModel):
    signed_url: str
    expiration: int
    


@router.post("/send-media", response_model=MediaSendResponse)
async def invite_user(
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client)
    ):
    
