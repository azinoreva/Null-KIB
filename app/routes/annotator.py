"""
This is an annotator, an annotator is a special user that only has access to feeds. Every server would have annotator credentials in environment variables. 
Then when they log in they get annotator priviledges. Annotators have very long access tokens so they work without stopping.
Annotation engine picks texts and analyses the text. then uses the categorizer. Annotator in itself is an app. 
"""
from fastapi import APIRouter, HTTPException, status, Header, Depends
from app.utility.auth import (
    create_annotator_token,
    issue_session,
    rotate_refresh_token,
    verify_refresh_token,
)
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
    if payload.annotator_id != settings.annotator_id \
            or payload.annotator_password != settings.annotator_password:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="Unauthorised")

    # Annotators work unattended for weeks, so both tokens are long lived.
    session = await issue_session(
        payload.annotator_id,
        access_expires_minutes=24*60*10,
        refresh_expires_minutes=24*60*30,
    )
    return {
        "refresh_token": session["refresh_token"],
        # The annotator routes check type == "annotator", so they need the
        # annotator token rather than a normal user access token.
        "access_token": create_annotator_token(
            payload.annotator_id, 24*60*10, session["jti"]
        )
    }




# Route to refresh_token
@router.post("/annotator_refresh")
async def annotator_refresher(
    data: dict=Depends(verify_refresh_token)
):
    session = await rotate_refresh_token(
        data,
        access_expires_minutes=24 * 60,
        refresh_expires_minutes=24 * 60 * 3,
    )
    return {
            "refresh_token": session["refresh_token"],
            "access_token": create_annotator_token(
                data["sub"], 24*60, session["jti"]
            )
            }

     
