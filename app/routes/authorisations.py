from fastapi import APIRouter, HTTPException, status, Header, Depends
from app.models.user import UserCreate, UserSignUp
from app.utility.auth import create_access_token, require_jwe_auth, verify_invitation_token, _invitation_signed_token, create_encrypted_token, decrypt_token, create_refresh_token, verify_refresh_token, contains_token
from uuid import uuid4
from pydantic import BaseModel, Field
from app.utility._redis import get_redis_client
from redis.asyncio import Redis



router = APIRouter()

# the user must have quota. Daily quota of 5 invites.  
class InviteUserReturn(BaseModel):
    invitation_token: str
    inviter_user_id: str
    expiration: int

# This app uses invitation only registration, so there is no public endpoint for creating users. Instead, users are invited by other users.
@router.post("/invite-user", response_model=InviteUserReturn)
async def invite_user(
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client)
    ):
    # User must be authenticated to invite another user, so we can get their user ID from the token
    inviter_user_id = user.get("sub")
    remaining_invite = await redis.get("remaining_invite{inviter_user_id}")
    if remaining_invite and int(remaining_invite) <=0:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="You have exhausted your daily invite limit")
    # If there is no remaining_invite set it means it is the first invite, then set it to 5 since it is 4 a day
    if not remaining_invite:
        await redis.set(f"remaining_invite{inviter_user_id}", 5, ex=86400)
    
    # create new user_id
    user_id = str(uuid4())
    # Create invitation token with new user_id
    token = await _invitation_signed_token(user_id=user_id)
    
    
    await redis.incrby(f"remaining_invite{inviter_user_id}", amount = -1) 
    
    return InviteUserReturn(
        invitation_token=token,
        inviter_user_id=inviter_user_id,
        expiration=20*60  # 20 minutes in seconds
    )



class ReturnUserCreate(BaseModel):
    user_id: str
    security_token: str
    salt_version: str

@router.post("/create-user", response_model=ReturnUserCreate) 
async def create_user(
    password: UserCreate,
    user_id: str = Depends(verify_invitation_token)
    
    ):
    if not user_id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired invitation token")
    if len(user_id) > 36 or len(user_id) < 32:  # UUIDs are 36 characters long or 32 without dashes
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid user ID in token")
    
    # create an encrypted token for this user one time. 
    return_doc = await create_encrypted_token(user_id=user_id, password=password.password)

    return ReturnUserCreate(
        user_id=return_doc.get("user_id"),
        security_token=return_doc.get("token"),
        salt_version=return_doc.get("salt_version")
    )

async def create_new_token_for_user(user_id: str, password: str) -> dict[str, str]:
    return await create_encrypted_token(user_id=user_id, password=password)

class SignInReturn(BaseModel):
    access_token: str
    refresh_token: str
    expires: int
@router.post("/sign-in", response_model=SignInReturn)
async def sign_in(
    _change: UserSignUp,
    user: str = Depends(contains_token),
    
    ):
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    # Now confirm if the user is legit
    decrypt_token(token=user, password=_change.password)

    # if _change.expired == True and not _change.password:
    #     raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Password required to change expired token")
    # Handle this area later on. If someone tries to change password when their token has not really expired inform everyone on their contact list that they have changed. 
    # No database used just create access token for this user
    user_id = user
    access_token = create_access_token(user_id=user_id, expires_minutes=24*60)  # Access token valid for 24 hours
    refresh_token = create_refresh_token(user_id=user_id, expires_minutes=24*60*7)  # Refresh token valid for 7 days

    return SignInReturn(
        access_token=access_token,
        refresh_token=refresh_token,
        expires=24*60*60  # 24 hours in seconds
    )

@router.post("/refresh", response_model=SignInReturn)
async def sign_in(
    user: str = Depends(verify_refresh_token),
    ):
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    
    # if _change.expired == True and not _change.password:
    #     raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Password required to change expired token")
    # Handle this area later on. If someone tries to change password when their token has not really expired inform everyone on their contact list that they have changed. 
    # No database used just create access token for this user
    user_id = user.get("user_id")
    access_token = create_access_token(user_id=user_id, expires_minutes=24*60)  # Access token valid for 24 hours
    refresh_token = create_refresh_token(user_id=user_id, expires_minutes=24*60*7)  # Refresh token valid for 7 days

    return SignInReturn(
        access_token=access_token,
        refresh_token=refresh_token,
        expires=24*60*60  # 24 hours in seconds
    )

class InvitationsLeft(BaseModel):
    remaining: int
    complete: int = Field(description = "The number of hours to expiration")
    
@router.post("/invitation_count", response_model=InvitationsLeft)
async def invitation_count(
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client)
    ):
    inviter_user_id = user.get("sub")
    remaining_invite = await redis.get(f"remaining_invite{inviter_user_id}")
    if not remaining_invite:
        remaining_invite = 5
    time_left = await redis.ttl(f"remaining_invite{inviter_user_id}")
    time_exp= round((int(time_left)/3600))
    
    return InvitationsLeft(remaining=int(remaining_invite), complete=time_exp)
