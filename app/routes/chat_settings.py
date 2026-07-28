import json
import time
from fastapi import APIRouter, HTTPException, status, Depends
from pydantic import BaseModel, Field
from app.utility.auth import decrypt_token, create_encrypted_token, require_jwe_auth
from app.utility._redis import get_redis_client
from redis.asyncio import Redis

router = APIRouter(prefix="/account", tags=["account"])

# -------------------------------------------------------------------------
# MODELS
# -------------------------------------------------------------------------
class PasswordChangeRequest(BaseModel):
    encrypted_token: str
    current_password: str = Field(min_length=8, max_length=15)
    new_password: str = Field(min_length=8, max_length=15)  

class PasswordChangeResponse(BaseModel):
    status: str
    new_encrypted_token: dict
    message: str

class ServerMessage(BaseModel):
    user_id: str
    message_type: str
    timestamp: int
    content: str

# -------------------------------------------------------------------------
# HELPER FUNCTIONS
# -------------------------------------------------------------------------
async def create_server_message(user_id: str, message_content: str, redis: Redis):
    """
    Create a server alert message for a user that lasts 30 days.
    This is used when a user changes their password to notify other users.
    """
    message_id = f"alert_{user_id}_{int(time.time())}"
    
    server_msg = {
        "user_id": user_id,
        "message_type": "password_changed",
        "timestamp": int(time.time() * 1000),
        "content": message_content
    }
    
    # Store for 30 days (2592000 seconds)
    await redis.set(f"server_alert:{user_id}", json.dumps(server_msg), ex=2592000)
    
    return message_id

async def get_server_message(user_id: str, redis: Redis):
    """
    Retrieve server alert message for a user if it exists.
    """
    alert_raw = await redis.get(f"server_alert:{user_id}")
    if alert_raw:
        return json.loads(alert_raw)
    return None

# -------------------------------------------------------------------------
# ROUTES
# -------------------------------------------------------------------------
@router.post("/change-password")
async def change_password(
    request: PasswordChangeRequest,
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client)
):
    """
    Change user password and generate a new encrypted token.
    
    Process:
    1. Decrypt the current encrypted token using the current password
    2. Verify the decryption was successful (get user_id)
    3. Validate new password requirements
    4. Create a new encrypted token with the new password
    5. Store a server alert message for 30 days indicating password change
    
    Returns: New encrypted token for the user
    """
    # Validate password constraints
    if len(request.new_password) > 15:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password must be max 15 characters"
        )
    
    if len(request.new_password) < 8:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password must be at least 8 characters"
        )
    
    if request.current_password == request.new_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must be different from current password"
        )
    
    # Step 1: Decrypt the current token to get user_id
    user_id = await decrypt_token(request.encrypted_token, request.current_password)
    if user_id != user.get("sub"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Current password is incorrect"
        )
    
    if not user_id or user_id is False:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token or password"
        )
    
    # Step 2: Create new encrypted token with new password
    try:
        new_token_data = await create_encrypted_token(user_id, request.new_password)
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )
    
    # Step 3: Create server alert message for 30 days
    alert_message = f"This user changed their password on {time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime())}, please confirm that they are the same person if you have ongoing conversations. This alert will be visible to other users for 30 days."
    await create_server_message(user_id, alert_message, redis)
    
    return PasswordChangeResponse(
        status="password_changed",
        new_encrypted_token=new_token_data,
        message="Password successfully changed. New encrypted token generated. This change will be visible to other users for 30 days."
    )

@router.get("/password-change-alert/{user_id}")
async def get_password_change_alert(
    user_id: str,
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client)
):
    """
    Check if a user has a password change alert.
    Used by clients before messaging a user to see if they recently changed password.
    
    Returns: Server alert message if exists, otherwise null
    """
    alert = await get_server_message(user_id, redis)
    
    if alert:
        return {
            "has_alert": True,
            "message": alert
        }
    
    return {
        "has_alert": False,
        "message": None
    }



@router.post("/push-notification-token")
async def set_push_notification_token(
    token: str = Field(..., description="Push notification token for the user"),
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client)
):
    """
    Store the user's push notification token in Redis.
    This token can be used to send push notifications to the user.
    
    Returns: Success message
    """
    user_id = user.get("sub")
    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid user"
        )
    
    # Store the push notification token in Redis with a TTL of 30 days (2592000 seconds)
    await redis.set(f"push_token:{user_id}", token, ex=2592000)
    
    return {
        "status": "success",
        "message": "Push notification token stored successfully."
    }

# OTher endpoints to create here. 
# 1. User saves how many messages he wants on the list of inbox and if it exceeds this it should notify them that the messages are at capacity. 
# 1b. User can set a time limit for how long messages should be kept in the inbox before they are deleted.
# 


