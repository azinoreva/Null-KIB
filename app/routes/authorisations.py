from fastapi import APIRouter, HTTPException, status, Header, Depends
from app.models.user import UserCreate, UserSignUp, UserAccount, RecoveryPolicy, SignIn, ForgotPassword,  RecreateData
from app.utility.auth import require_jwe_auth, verify_invitation_token, _invitation_signed_token, create_encrypted_token, decrypt_token, verify_refresh_token, issue_session, rotate_refresh_token, sign_user_id, verify_user_id
from uuid import uuid4
from pydantic import BaseModel, Field
from app.utility._redis import get_redis_client
from redis.asyncio import Redis
import random
from app.utility.mails_n_sms import send_otp_sms
from app.utility.limiter import exponential_backoff
from app.utility.config import settings
import hashlib, secrets, time, base64, json
from enum import Enum

from typing import Optional
router = APIRouter()


def hash_password(password: str) -> tuple[str, str]:
    """Generates a secure salt and hashes the password using scrypt."""
    # 1. Generate a secure, random 16-byte salt
    salt = secrets.token_bytes(16)
    
    # 2. Hash the password using the slow scrypt algorithm
    # n=16384, r=8, p=1 are standard secure work factors
    password_hash = hashlib.scrypt(
        password.encode('utf-8'),
        salt=salt,
        n=16384, r=8, p=1
    )
    #convert the bytes to base64 encoded string
    salt = base64.b64encode(salt).decode('utf-8')
    password_hash = base64.b64encode(password_hash).decode('utf-8')
    return salt, password_hash

def verify_password(input_password: str, saved_salt: str, saved_hash: str) -> bool:
    """Re-hashes the input password with the saved salt to verify it."""

    # 1. Decode the Base64 salt back into bytes for hashlib.scrypt
    salt_bytes = base64.b64decode(saved_salt)

    # 2. Hash the input attempt using the raw bytes salt
    new_hash = hashlib.scrypt(
        input_password.encode('utf-8'),
        salt=salt_bytes,
        n=16384, r=8, p=1
    )

    # 3. Encode new_hash to Base64 to match saved_hash format safely
    new_hash_b64 = base64.b64encode(new_hash).decode('utf-8')

    # 4. Use secrets.compare_digest on two string objects to prevent timing attacks
    return secrets.compare_digest(new_hash_b64, saved_hash)

def normalize_phone_number(phone_number: str) -> str:
    #i need it in the format of 2341234567890
    if phone_number.startswith("+"):
        phone_number = phone_number[1:]  # Remove the '+' sign
    if phone_number.startswith("0"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid phone number format. It should not start with '0'. Add country code")
    return phone_number
class UserCreate(BaseModel):
    phone_number: str = Field(..., min_length=10, max_length=15)


@router.post("/create-new-user-preprocess")
async def create_new_user_preprocess(
    user: UserCreate,
    redis: Redis = Depends(get_redis_client)
):
    """
    This endpoint checks if the phone number already exists and if it does not, it generates a 6 digit pin that expires in 10 minutes
    """
    phone_number = normalize_phone_number(user.phone_number)

    # check if this phone number already exists in the redis members set
    if await redis.hexists("phone_numbers", phone_number):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Not allowed")
    # Lets do exponential backoff for this using redis so the user does not waste our sms.
    check_phone_block = await exponential_backoff(redis, phone_number)
    if check_phone_block:
        pin = random.randint(100000, 999999)  # Generate a 6-digit pin

        # Send to appropriate service to send the pin to the user via SMS or other means
        await send_otp_sms(phone_number=phone_number, otp=str(pin))

    # Set the pin in Redis for 10 minutes
    await redis.set(f"otp_{phone_number}", pin, ex=600)  # 600 seconds = 10 minutes

    # remove later
    print(pin)
    return {    
        "phone_number": phone_number,
        "otp_sent": True,
        "message": "A pin has been sent to your phone number. It will expire in 10 minutes."
        }

class UserCreatePostProcess(UserCreate):
    pin: str = Field(..., min_length=6, max_length=6)
    password: str = Field(..., min_length=8, max_length=20)
    encrypted_blob: str = Field(..., max_length=10000)


class ReturnUserCreate(BaseModel):
    user_id: str
    salt_version: int
    security_token: str
    schema_version: int
    recovery_type: RecoveryPolicy
    invitation_count: int
    passport: str

@router.post("/create-new-user-postprocess", response_model=ReturnUserCreate)
async def create_new_user_postprocess(
    user: UserCreatePostProcess,
    redis: Redis = Depends(get_redis_client)
):
    phone_number = normalize_phone_number(user.phone_number)

    # Get the pin from Redis
    stored_pin = await redis.get(f"otp_{phone_number}")

    # Check if the pin is correct
    if stored_pin != user.pin:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Incorrect pin")

    # Hash the password
    salt, password_hash = hash_password(user.password)
    user_id = str(uuid4())
    # create a json to store the user details
    account = UserAccount(
        _id=user_id,
        phone_number=phone_number,
        password=password_hash,
        salt=salt,
        invitation_count=5,   # Every user with a phone number starts with 5 invites if the user has no phone number he would have to wait for 30 days after creation. 
        last_invitation_reset=None,
        push_notification_token=[],
        date_created=int(time.time()),
        recovery_type="standard",
        settings_blob=None, # This is the users settings but encrypted
        schema_version=1,
        encrypted_blob=user.encrypted_blob  # This encrypted blob is the users encrypted password.
    )
    json_doc = json.dumps(account.model_dump())
    
    await redis.hset("users", user_id, json_doc)
    # add a map for phon_number to user_id
    await redis.hset(f"phone_numbers", phone_number, user_id)

    # Also encrypt this data for the user to store, this is for safety incase the server loses its db. It would know and be able to restore a user.
    # NOTE: the JWE is keyed with the PLAINTEXT password, because the client is the one
    # that has to decrypt it (see account_recovery) and it only ever knows the password.
    security_token_doc = await create_encrypted_token(password=user.password, details=account.model_dump())

    # Sign the user_passport (inside build_user_details)
    return_doc = {
        **build_user_details(user_id, json.loads(json_doc)),
        **security_token_doc,
    }
    # Delete the pin from Redis
    await redis.delete(f"otp_{phone_number}")
    return return_doc


# the user must have quota. Daily quota of 5 invites.  
class InviteUserReturn(BaseModel):
    invitation_token: str
    inviter_user_id: str
    expiration: int

@router.post("/invite-user", response_model=InviteUserReturn)
async def invite_user(
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client)
    ):
    # User must be authenticated to invite another user, so we can get their user ID from the token
    inviter_user_id = user.get("sub")
    raw_doc = await redis.hget("users", inviter_user_id)

    if raw_doc:
        user_doc = json.loads(raw_doc)
        if user_doc.get("recovery_type") == "lockdown":
            # Check if its been 30 days since registration
            if int(time.time()) - int(user_doc.get("date_created")) > 2592000:
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="You need to wait for upto 30 days to be eligible to invite another user")
        remaining_invite = user_doc.get("invitation_count")
        last_invitation_reset = user_doc.get("last_invitation_reset")

        if remaining_invite is not None and int(remaining_invite) <= 0:
            now = int(time.time())
            week = 86400 * 7  # 7 days in seconds

            if last_invitation_reset:
                last_reset = int(last_invitation_reset)

                elapsed = now - last_reset

                # Number of complete 7-day periods that have passed
                weeks_passed = elapsed // week

                # Remaining time inside the current 7-day period
                time_remaining_cycle = elapsed % week

                if weeks_passed >= 1:
                    # Move reset forward by exact 7-day intervals
                    new_reset_time = last_reset + (weeks_passed * week)

                    user_doc["invitation_count"] = 5
                    user_doc["last_invitation_reset"] = new_reset_time

                    await redis.hset(
                        "users",
                        inviter_user_id,
                        json.dumps(user_doc)
                    )

                else:
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail=f"You have already invited 5 users this week. It will reset in {week - time_remaining_cycle} seconds."
                    )

            else:
                # First time setting the reset timer
                user_doc["last_invitation_reset"] = now
                user_doc["invitation_count"] = 5

                await redis.hset(
                    "users",
                    inviter_user_id,
                    json.dumps(user_doc)
                )
    # create new user_id
    user_id = str(uuid4())
    # Create invitation token with new user_id
    token = await _invitation_signed_token(user_id=user_id)
    
    
    return InviteUserReturn(
        invitation_token=token,
        inviter_user_id=inviter_user_id,
        expiration=20*60  # 20 minutes in seconds
    )

# For now the invitation thing would not be implemented. All users will not be annonymous for now the invitation should be server based

class UserCreatePassword(BaseModel):
    password: str = Field(max_length=20, min_length=8)
    encrypted_blob:str = Field(..., max_length=10000) 

@router.post("/create-user", response_model=ReturnUserCreate) 
async def create_user(
    payload: UserCreatePassword,
    user_id: str = Depends(verify_invitation_token),
    redis: Redis = Depends(get_redis_client),
    ):
    if not user_id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired invitation token")
    if len(user_id) > 36 or len(user_id) < 32:  # UUIDs are 36 characters long or 32 without dashes
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid user ID in token")
    
    salt, password_hash = hash_password(password=payload.password)
    account = UserAccount(
            _id=user_id,
            password=password_hash,
            salt=salt,
            invitation_count=5,   # Every user with a phone number starts with 5 invites if the user has no phone number he would have to wait for 30 days after creation. 
            last_invitation_reset=None,
            push_notification_token=[],
            date_created=int(time.time()),
            recovery_type=RecoveryPolicy.LOCKDOWN,
            settings_blob=None,
            schema_version=1,
            encrypted_blob=payload.encrypted_blob
        )
    json_doc = json.dumps(account.model_dump())
        
    
    
    await redis.hset("users", user_id, json_doc)
    
    # Also encrypt this data for the user to store. Keyed with the PLAINTEXT
    # password so the client can decrypt it (see create-new-user-postprocess).
    security_token_doc = await create_encrypted_token(password=payload.password, details=account.model_dump())
    
    return_doc = {
            **build_user_details(user_id, json.loads(json_doc)),
            **security_token_doc,
    }
        
    return return_doc


def build_user_details(user_id: str, user_doc: dict) -> dict:
    """The document every user gets back about their own account.

    Signup hands this out directly; /get-details rebuilds it for a user who
    signed in from another app and never saw the signup response. The
    security_token (a JWE of the whole account, keyed with the user's
    plaintext password) is added by the caller, since it must be minted
    fresh for the password that was just supplied.
    """
    return {
        "user_id": user_id,
        "schema_version": int(user_doc.get("schema_version", 1)),
        "recovery_type": user_doc.get("recovery_type", RecoveryPolicy.STANDARD.value),
        "invitation_count": int(user_doc.get("invitation_count", 0)),
        "passport": sign_user_id(user_id),
    }


class UserDetailsRequest(BaseModel):
    password: str = Field(
        ...,
        min_length=8,
        max_length=20,
        description=(
            "The account password. The encrypted security_token is keyed with "
            "it, so we cannot rebuild it without it."
        ),
    )


@router.post("/get-details", response_model=ReturnUserCreate)
async def get_details(
    payload: UserDetailsRequest,
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client),
):
    """Hand back everything signup gave, to a user who already has an account.

    Signing in from a second app returns only tokens, so that app never
    learns the user_id, recovery policy, schema version, invitation quota,
    passport signature or the encrypted recovery token. This route closes
    that gap: with a valid access token plus the account password it
    returns the exact same document /create-new-user-postprocess does.
    """
    user_id = user.get("sub")
    raw_doc = await redis.hget("users", user_id)
    if not raw_doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Account not found")

    user_doc = json.loads(raw_doc)

    if not verify_password(payload.password, user_doc["salt"], user_doc["password"]):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    security_token_doc = await create_encrypted_token(
        password=payload.password, details=user_doc
    )

    return {
        **build_user_details(user_id, user_doc),
        **security_token_doc,
    }

async def account_recovery(blob:str, user_id: str, password: str, redis):
    document = await decrypt_token(token=blob, password=password)
    # The payload is the UserAccount document. It has been serialised a few
    # different ways over time, so accept every spelling of the id and store
    # it back under the "_id" alias the rest of the app expects.
    recovered_id = (
        document.get("_id") or document.get("id") or document.get("user_id")
    )
    if recovered_id != user_id:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    if "_id" not in document:
        document["_id"] = recovered_id
        document.pop("id", None)

    # Handle schema version here later. But now save it to redis but first check if document have a phone
    pipe = redis.pipeline()
    pipe.hset("users", recovered_id, json.dumps(document))
    if document.get("phone_number"):
        pipe.hset("phone_numbers", document["phone_number"], recovered_id)
    await pipe.execute()

    return document



class SignInReturn(BaseModel):
    access_token: str
    refresh_token: str
    expires: int
    user_id: str

@router.post("/sign-in", response_model=SignInReturn)
async def sign_in(
    user: SignIn,
    redis: Redis = Depends(get_redis_client)
    ):
    # A user may not have user_id but have phone number
    
    # Check the user_id in Redis or phone number
    user_id = None
    raw_doc = None
    if user.user_id:
        user_id = user.user_id
        raw_doc = await redis.hget("users", user_id)
    elif user.phone_number:
        user_phone = normalize_phone_number(user.phone_number)
        user_id = await redis.hget("phone_numbers", user_phone)
        if user_id:
            raw_doc = await redis.hget("users", user_id)
    else:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    if not user_id:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    if not raw_doc and not user.encrypted_document_blob:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    if user.encrypted_document_blob:
        user_doc = await account_recovery(blob=user.encrypted_document_blob, user_id=user_id, password=user.password, redis=redis)
    else:
        user_doc = json.loads(raw_doc)

    # Now confirm if the user is legit using password and hash
    if not verify_password(user.password,  user_doc["salt"], user_doc["password"]):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    # Give the user access
    session = await issue_session(user_id, access_expires_minutes=24*60,
                                  refresh_expires_minutes=24*60*7)

    return SignInReturn(
        access_token=session["access_token"],
        refresh_token=session["refresh_token"],
        expires=24*60*60,  # 24 hours in seconds,
        user_id=user_doc["user_id"]
    )
        

@router.post("/forgot_password")
async def sign_in_exchange(
    user: ForgotPassword,
    redis: Redis = Depends(get_redis_client)
    ):
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    if user.user_id:
    # check for user_id in redis
    
        raw_doc = await redis.hget("users", user.user_id)
        if not raw_doc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    
        user_doc = json.loads(raw_doc)
        # Now send the users encrypted blob so they figure out themselves
        document = user_doc.get("encrypted_blob")
        return {"message": document}
    elif user.phone_number and not user.pin: 
        # This means it is the first time so Check for phone in redis
        phone_number = normalize_phone_number(user.phone_number)
        if not await exponential_backoff(redis, phone_number):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Too many requests")
        
        if await redis.hexists("phone_numbers", phone_number):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="if this phone number is registered, an sms will be sent to you")
        # Make otp and send it
        otp = random.randint(100000, 999999)
        await redis.set(f"phone_recovery_otp_{user.phone_number}", otp, ex=600)  # 600 seconds = 10 minutes    
         
        # Send to appropriate service to send the pin to the user via SMS or other means
        await send_otp_sms(phone_number=phone_number, otp=str(otp))

        return {"message": "An otp has been sent to your phone number do it in 10 minutes or it will be deleted"} 

    elif user.phone_number and user.pin:
        # Check if the pin is correct
        phone_number = normalize_phone_number(user.phone_number)
        otp = await redis.get(f"phone_recovery_otp_{phone_number}")
        if not otp:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
        if str(otp) != user.pin:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
        # Find the user_id from phone
        user_id = await redis.hget("phone_numbers", phone_number)
        raw_doc = await redis.hget("users", user_id)
        user_doc = json.loads(raw_doc)
        # Now send the users encrypted blob so they figure out themselves
        document = user_doc.get("encrypted_blob")
        return {"message": document}

    else:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    

@router.post("/refresh", response_model=SignInReturn)
async def refresh_session(
    payload: dict = Depends(verify_refresh_token),
):
    """Rotate the session.

    verify_refresh_token only decodes; rotate_refresh_token burns the old
    refresh row and issues a new pair, and raises 401 if the old one comes
    back a second time (reuse) or the session was revoked.
    """
    if not payload:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    session = await rotate_refresh_token(payload)

    return SignInReturn(
        access_token=session["access_token"],
        refresh_token=session["refresh_token"],
        expires=24*60*60  # 24 hours in seconds
    )

class InvitationsLeft(BaseModel):
    remaining: int
    next_reset: int
    
@router.get("/invitation_count", response_model=InvitationsLeft)
async def invitation_count(
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client)
    ):
    inviter_user_id = user.get("sub")
    remaining_doc = json.loads(await redis.hget("users", inviter_user_id))
    remaining_invite = remaining_doc.get("invitation_count")
    complete = remaining_doc.get("last_invitation_reset")
    # If complete is none then set it as 24 hours from now
    if complete is None:
        time_exp = int(time.time()) + 24*60*60
    else:
        time_exp = int(complete)
    
    return InvitationsLeft(remaining=int(remaining_invite), next_reset=time_exp)


class Passport(BaseModel):
    passport: str = Field(..., alias="passport_token", max_length=500)
    user_id: str = Field(..., alias="userId", max_length=40)
    invite_pin: Optional[str] = Field(None, max_length=10)

@router.post("/server-entry", response_model=SignInReturn)
async def server_entry(
    passport: Passport,
    redis: Redis = Depends(get_redis_client)
):
    # Later Do a more serious rate limiting that uses someone's forwarded ip address and the user_id using redis

    if settings.server_type == "private" and passport.invite_pin is None:
        raise HTTPException(status_code=403, detail="Invite pin required")

    # Check if the passport is valid
    confirm = verify_user_id(passport.user_id, passport.passport)
    if not confirm:
        raise HTTPException(status_code=403, detail="Invalid passport")
    
    session = await issue_session(passport.user_id, access_expires_minutes=24*60,
                                  refresh_expires_minutes=24*60*7)

    return SignInReturn(
            access_token=session["access_token"],
            refresh_token=session["refresh_token"],
            expires=24*60*60  # 24 hours in seconds
        )
# Make one more route where 2 users would submit their servers list and commonality would be shown. so that messages can flow through these other servers. then in the app add a table for server list so that messages can hop across multiple servers if one is down.
class Servers(BaseModel):
    server_ids: list[str] = Field(..., description="List of server ids", max_length=500)
@router.post("/add-servers")
async def exchange_servers_add(
    servers: Servers,
    user: dict = Depends(require_jwe_auth), 
    redis: Redis = Depends(get_redis_client)
):
    # save the servers list to redis
    await redis.sadd(f"servers:{user['user_id']}", *servers.server_ids)

    return {
        "message": "Servers saved successfully"
    }

    

class ConfirmServers(BaseModel):
    user_id: str = Field(..., description="User id", max_length=40)
@router.post("/exchange-servers", response_model=Servers)
async def exchange_servers(
    servers: ConfirmServers,
    user: dict = Depends(require_jwe_auth), 
    redis: Redis = Depends(get_redis_client)
):
    # get the servers list from redis
    servers_list = await redis.smembers(f"servers:{servers.user_id}")
    if servers_list:
        return Servers(server_ids=list(servers_list))
    # The client app is to use the very first server it has in common with the other user to send the message. 
    else: 
        return Servers(server_ids=[])


