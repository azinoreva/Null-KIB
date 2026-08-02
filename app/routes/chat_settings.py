import json, time
from typing import Optional
from fastapi import APIRouter, HTTPException, status, Depends
from pydantic import BaseModel, Field
from app.utility.auth import decrypt_token, create_encrypted_token, require_jwe_auth
from app.utility._redis import get_redis_client
from redis.asyncio import Redis
from app.routes.authorisations import verify_password, hash_password
from enum import Enum
from app.utility.expo import send_push_message

router = APIRouter(prefix="/account", tags=["account"])

# -------------------------------------------------------------------------
# MODELS
# -------------------------------------------------------------------------
class PasswordChangeRequest(BaseModel):
    encrypted_blob: str
    current_password: str = Field(min_length=8, max_length=15)
    new_password: str = Field(min_length=8, max_length=15)  

class PasswordChangeResponse(BaseModel):
    status: str
    new_encrypted_token: dict
    message: str

# -------------------------------------------------------------------------
# HELPER FUNCTIONS
# -------------------------------------------------------------------------

# -------------------------------------------------------------------------
# ROUTES
# -------------------------------------------------------------------------
@router.post("/change-password")
async def change_password(
    request: PasswordChangeRequest,
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client)
):
    if request.current_password == request.new_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must be different from current password"
        )
    # Check the user_id in the redis hash to ensure the user exists and is authenticated
    user_id = user.get("sub")
    user = await redis.hget("users", user_id)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    user = json.loads(user)
    verified = await verify_password(request.current_password, user.get("salt"), user.get("password_hash"))
    if not verified:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid current password"
        )
    
    # Step 1: Update the password in Redis
    new_password_hash, new_salt = await hash_password(request.new_password)
    # edit user
    user["password_hash"] = new_password_hash
    user["salt"] = new_salt
    # save the encrypted blob
    user["encrypted_blob"] = request.encrypted_blob

    await redis.hset("users", user_id, json.dumps(user))
    
    # Step 2: Generate a new encrypted token
    new_token_data = await create_encrypted_token(request.new_password, user)
    return PasswordChangeResponse(
        status="password_changed",
        new_encrypted_token=new_token_data,
        message="Password successfully changed. New encrypted token generated."
    )

@router.post("/push-notification-token")
async def set_push_notification_token(
    token: str = Field(..., description="Push notification token for the user"),
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client)
):
    
    user_id = user.get("sub")
    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid user"
        )
        
    # 1. Fetch user data from Redis
    user_data_str = await redis.hget("users", user_id)
    if not user_data_str:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
        
    # 2. Safely parse the existing user JSON document
    try:
        user_data = json.loads(user_data_str)
    except json.JSONDecodeError:
    # Fallback if the data in Redis happens to be malformed
        user_data = {}

    # 3. Ensure the tokens field exists and is a list
    current_tokens = user_data.get("push_notification_token")
    
    if isinstance(current_tokens, list):
        # Prevent adding duplicate tokens to the list
        if token not in current_tokens:
            current_tokens.append(token)
    elif isinstance(current_tokens, str) and current_tokens:
        # If it was previously saved as a single string, convert it to a list
        if current_tokens == token:
            user_data["push_notification_token"] = [token]
        else:
            user_data["push_notification_token"] = [current_tokens, token]
    else:
        # Initialize a new list if the field was missing or null
        user_data["push_notification_token"] = [token]

    # 4. Save the merged object back to the Redis hash
    await redis.hset("users", user_id, json.dumps(user_data))
    
    return {
        "status": "success",
        "message": "Push notification token updated successfully."
    }

class NotificationType(Enum, str):
    PING = "ping"
    MESSAGE = "message"
    SERVER_MESSAGE = "server_message"

class SentTo(BaseModel):
    user_id:str
    notification_type: NotificationType
    message: Optional[str] = Field(None, max_length=100, description="Message content for MESSAGE notification type. Max length 100 characters.")

# Put a hard rate limit so someone can't spam the push notification system. For example, limit to 1 notification per minute. We also need to log unusual uses like for instance if someone is not knowing the user_id and is trying to send a notification to a user_id that doesn't exist. We also need to log if someone is trying to send a notification to a user_id that exists but is not their own user_id. We also need to log if someone is trying to send a notification to a user_id that exists but is not their own user_id and the notification_type is not "ping". We also need to log if someone is trying to send a notification to a user_id that exists but is not their own user_id and the notification_type is "ping" but the message is empty. We also need to log if someone is trying to send a notification to a user_id that exists but is not their own user_id and the notification_type is "ping" but the message is too long (more than 100 characters).
@router.post("/send_push_notification")
async def send_push_notification(
    sent_to: SentTo,
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client)
):
    
    # check the user_id if it exists. 
    recipient = await redis.hget("users", sent_to.user_id)
    if not recipient:
        # log the unusual use case
        #logger.warning("Attempt to send notification to non-existent user_id: %s", sent_to
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="invalid query"
        )
    if sent_to.user_id == user.get("sub"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot send notification to yourself"
        )

    notification_tokens = json.loads(recipient).get("push_notification_token", [])
    if sent_to.notification_type == NotificationType.PING:
        message = "Ping from user {}".format(user.get("sub"))
        for token in notification_tokens:
            send_push_message(token,  message)

    elif sent_to.notification_type == NotificationType.MESSAGE:
        if not sent_to.message:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Message cannot be empty for MESSAGE notification type"
            )
        message = "Message from user {}: {}".format(user.get("sub"), sent_to.message)
        for token in notification_tokens:
            send_push_message(token,  message)

    elif sent_to.notification_type == NotificationType.SERVER_MESSAGE:
        if not sent_to.message:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Message cannot be empty for SERVER_MESSAGE notification type"
            )
        message = "Server message: {}".format(sent_to.message)
        for token in notification_tokens:
            send_push_message(token,  message)
    return {
        "status": "success",
        "message": "Notification sent successfully."
    }
