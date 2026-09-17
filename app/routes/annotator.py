"""
This is an annotator, an annotator is a special user that only has access to feeds. Every server would have annotator credentials in environment variables. 
Then when they log in they get annotator priviledges. Annotators have very long access tokens so they work without stopping.
Annotation engine picks texts and analyses the text. then uses the categorizer. Annotator in itself is an app. 
"""
from fastapi import APIRouter, HTTPException, status, Header, Depends
from app.utility.auth import  create_refresh_token, verify_refresh_token, create_annotator_token
from pydantic import BaseModel, Field
from app.utility._redis import get_redis_client
from redis.asyncio import Redis
from app.utility.config import settings

from typing import Optional
router = APIRouter()


# Route to login
class AnnotatorLogin(BaseModel):
    annotator_id: str = Field(..., max_length=32)
    annotator_password: str = Field(..., max_length=32)
        

@router.post("/annotator_login")
async def login_annotator(
    payload: AnnotatorLogin,
    redis: Redis= Depends(get_redis_client)
):
    if payload.annotator_id == settings.annotator_id and payload.annotator_id == settings.annotator_id:
            refresh_token= create_refresh_token(payload.annotator_id, 24*60*30)
            access_token= create_annotator_token(payload.annotator_id, 24*60*10)
            return {
                "refresh_token": refresh_token,
                "access_token": access_token
            }
    else:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                                detail= "Unauthorised")
    
        



# Route to refresh_token
@router.post("/annotator_refresh")
async def annotator_refresher(
    data: dict=Depends(verify_refresh_token) 
):
    refresh_token= create_refresh_token(settings.annotator_id, 24*60*3)
    access_token= create_annotator_token(settings.annotator_id, 24*60)
    return {
            "refresh_token": refresh_token,
            "access_token": access_token
            }
     
