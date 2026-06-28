import hashlib, json, time, jwt
from typing import Any
from uuid import uuid4
from fastapi import HTTPException, Request, Security, status, WebSocket
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwcrypto import jwk, jwe
from jwcrypto.common import base64url_encode
from .config import settings
from . import _redis



bearer_scheme = HTTPBearer(auto_error=False)


def _get_jws_secret() -> str:
	if not settings.jwe_secret:
		raise HTTPException(
			status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
			detail="JWS secret is not configured",
		)
	return settings.jwe_secret


def create_access_token(user_id: str, expires_minutes: int ) -> str:
	exp_minutes = expires_minutes if expires_minutes is not None else settings.jwe_exp_minutes
	secret = _get_jws_secret()
	payload: dict[str, Any] = {
		"sub": user_id,
		"iat": int(time.time()),
		"exp": int(time.time()) + (exp_minutes * 60),
	}
	token = jwt.encode(payload, secret, algorithm="HS256")
	return token

async def verify_access_token(
	request: Request,
	token: HTTPAuthorizationCredentials | None = Security(bearer_scheme),
) -> dict[str, Any]:
	secret = _get_jws_secret()
	try:
		payload = jwt.decode(token, secret, algorithms=["HS256"])
	except jwt.ExpiredSignatureError:
		raise HTTPException(
			status_code=status.HTTP_401_UNAUTHORIZED,
			detail="Token expired",
		)
	except jwt.InvalidTokenError:
		raise HTTPException(
			status_code=status.HTTP_401_UNAUTHORIZED,
			detail="Invalid token",
		)

	if not payload.get("sub"):
		raise HTTPException(
			status_code=status.HTTP_401_UNAUTHORIZED,
			detail="Token subject missing",
		)

	return payload


async def require_jwe_auth(request: Request,
	credentials: HTTPAuthorizationCredentials | None = Security(bearer_scheme),
) -> dict[str, Any]:
	if not credentials or not credentials.credentials:
		raise HTTPException(
			status_code=status.HTTP_401_UNAUTHORIZED,
			detail="Missing bearer token",
		)
	token = credentials.credentials.strip()
	if not token:
		raise HTTPException(
			status_code=status.HTTP_401_UNAUTHORIZED,
			detail="Missing bearer token",
		)
	payload = await verify_access_token(token)
	request.state.user_id = payload.get("sub")

	return payload





async def require_jwe_auth_ws(websocket: WebSocket) -> dict[str, Any]:
    """
    WebSocket-flavored counterpart to require_jwe_auth.

    Reads the token from the `token` query parameter instead of the
    Authorization header, since RN/browser WebSocket clients can't
    reliably set custom headers on the handshake.

    Use as a dependency the same way require_jwe_auth is used:

        @router.websocket("/tunnel")
        async def websocket_tunnel_endpoint(
            websocket: WebSocket,
            token_payload: dict = Depends(require_jwe_auth_ws),
            redis = Depends(get_redis_client),
        ):
            user_id = token_payload["sub"]
            ...

    On failure this closes the socket with code 1008 (policy violation)
    and raises, mirroring require_jwe_auth's "fail with a 401-equivalent"
    behavior as closely as a WebSocket handshake allows. FastAPI does not
    let you return a normal HTTP 401 body once the handshake has started,
    so closing the socket is the correct equivalent here.
    """
    token = websocket.query_params.get("token")

    if not token or not token.strip():
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Missing token")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing token query parameter",
        )

    token = token.strip()
    secret = _get_jws_secret()

    try:
        payload = jwt.decode(token, secret, algorithms=["HS256"])
    except jwt.ExpiredSignatureError:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Token expired")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token expired",
        )
    except jwt.InvalidTokenError:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Invalid token")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token",
        )

    if not payload.get("sub"):
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Token subject missing")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token subject missing",
        )

    # Reject refresh tokens here explicitly -- create_refresh_token sets
    # type="refresh_token" and access tokens have no "type" key at all.
    # Without this check, a leaked refresh token could be used to open a
    # live tunnel, which is a stronger capability than it should grant.
    if payload.get("type") == "refresh_token":
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Refresh tokens not accepted")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh tokens cannot be used for WebSocket auth",
        )

    return payload


def _derive_encryption_key(password: str, salt: str, salt_version: str = "v1") -> jwk.JWK:
	"""
	Derive JWE key from password and salt.
	
	Args:
		password: The password to derive the key from
		salt: The salt value
		salt_version: The version of salt algorithm to use (default: "v1")
	"""
	# Validate password length
	if len(password) > 15:
		raise ValueError("Password must be max 15 characters")
	
	# Combine password, salt, and version, then hash
	combined = f"{password}:{salt}:{salt_version}".encode("utf-8")
	key_bytes = hashlib.sha256(combined).digest()
	return jwk.JWK(kty="oct", k=base64url_encode(key_bytes))


async def create_encrypted_token(user_id: str, password: str) -> dict[str, Any]:
	"""
	Create a user_id and encrypt it in a JWE token.
	
	Args:
		user_id: The ID of the user to encrypt
		password: Max 15 character password for encryption key
		
	Returns:
		dict with 'token' (format: v1:salt:jwe_token), 'user_id', and 'salt' keys
	"""
	if len(password) > 15:
		raise ValueError("Password must be max 15 characters")
	
	# Create versioned salt
	salt_version = "v1"
	salt = hashlib.sha256(str(uuid4()).encode()).hexdigest()[:16]
	salt_with_version = f"{salt_version}:{salt}"
	
	# Derive encryption key from password and salt
	key = _derive_encryption_key(password, salt, salt_version)
	
	# Create payload with 90-day expiration - REMOVE password from here!
	issued_at = int(time.time())
	payload: dict[str, Any] = {
		"user_id": user_id,
		"iat": issued_at,
		"exp": issued_at + (90 * 24 * 60 * 60),  # 90 days
	}
	
	plaintext = json.dumps(payload, separators=(",", ":")).encode("utf-8")
	protected_header = {"alg": "dir", "enc": "A256GCM", "typ": "JWE"}
	
	token = jwe.JWE(plaintext=plaintext, protected=protected_header)
	token.add_recipient(key)
	encrypted_token = token.serialize(compact=True)
	
	# Format: version:salt:encrypted_token
	formatted_token = f"{salt_with_version}:{encrypted_token}"
	
	return {
		"token": formatted_token,
		"user_id": user_id,
		"salt_version": salt_version,
	}

async def contains_token(
		request: Request, 
		credentials: HTTPAuthorizationCredentials | None = Security(bearer_scheme)
		):
	if not credentials or not credentials.credentials:
		raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
	token = credentials.credentials.strip()
	if not token:
		raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
	return token
	

async def decrypt_token(token: str, password: str) -> str:
	"""
	Decrypt a JWE token using password and extracted salt.
	
	Args:
		token: Encrypted token in format v1:salt:jwe_token
		password: Password used during encryption
		salt_version: The version of salt algorithm to use (default: "v1")
		
	Returns:
		Payload dict on success, False on decryption failure
	"""
	try:
		if len(password) > 15:
			raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Password must be max 15 characters")
		
		# Parse token format: version:salt:jwe_token
		parts = token.split(":", 2)
		if len(parts) != 3:
			raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token format")
		
		salt_version, salt, jwe_token = parts
		
		# Derive the same encryption key using password and salt with version
		key = _derive_encryption_key(password, salt, salt_version)
		
		# Deserialize and decrypt
		jwe_obj = jwe.JWE()
		jwe_obj.deserialize(jwe_token)
		jwe_obj.decrypt(key)
		payload = json.loads(jwe_obj.payload.decode("utf-8"))
		
		# Verify expiration
		exp = payload.get("exp")
		if not isinstance(exp, int) or exp < int(time.time()):
			raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token expired")
		
		return payload.get("user_id")
		
	except Exception:
		raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")


async def _invitation_signed_token(user_id: str) -> str:
	"""
	Create a signed JWS invitation token for a user.
	
	Args:
		user_id: UUID of the user to create invitation for
		
	Returns:
		Signed JWT token
		
	Raises:
		HTTPException: If invitation key is not configured
	"""
	if not settings.invitation_jws_key:
		raise HTTPException(
			status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
			detail="Invitation JWS key is not configured",
		)
	
	# Create payload with 20-minute expiration
	issued_at = int(time.time())
	payload: dict[str, Any] = {
		"user_id": user_id,
		"iat": issued_at,
		"exp": issued_at + (20 * 60),  # 20 minutes
	}
	
	# Create signed JWS token
	token = jwt.encode(payload, settings.invitation_jws_key, algorithm="HS256")
	
	# Save user_id to Redis for 30 minutes (expires after token expiry)
	await _redis.set(f"invitation:{user_id}", user_id, ex=30*60)
	
	return token


async def verify_invitation_token(
	request: Request,
	token: HTTPAuthorizationCredentials | None = Security(bearer_scheme)
	) -> str | None:
	"""
	Verify an invitation token and return the user_id if valid.
	
	Args:
		token: The invitation JWS token to verify
		
	Returns:
		User ID if token is valid, None otherwise
	"""
	if not settings.invitation_jws_key:
		return None
	
	try:
		# Decode and verify the token
		payload = jwt.decode(token, settings.invitation_jws_key, algorithms=["HS256"])
	except jwt.ExpiredSignatureError:
		return None
	except jwt.InvalidTokenError:
		return None
	
	user_id = payload.get("user_id")
	if not user_id:
		return None
	
	# Verify user_id exists in Redis
	redis_user_id = await _redis.get(f"invitation:{user_id}")
	if redis_user_id != user_id:
		return None
	
	# Remove from Redis after confirmation
	await _redis.delete(f"invitation:{user_id}")
	
	return user_id

def create_refresh_token(user_id, expires_minutes=None)-> str:
	exp_minutes = expires_minutes if expires_minutes is not None else settings.jwe_exp_minutes
	secret = _get_jws_secret()
	payload: dict[str, Any] = {
		"sub": user_id,
		"iat": int(time.time()),
		"exp": int(time.time()) + (exp_minutes * 60),
		"type": "refresh_token"
	}
	token = jwt.encode(payload, secret, algorithm="HS256")
	
	return token
async def verify_refresh_token(
    credentials: HTTPAuthorizationCredentials | None = Security(bearer_scheme)
) -> dict[str, Any]:
    # 2. Check if credentials were provided in the header
    if not credentials or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing bearer token",
        )
        
    token = credentials.credentials.strip()
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing bearer token",
        )

    # 3. Proceed with your existing verification logic using the extracted token
    secret = _get_jws_secret()
    try:
        payload = jwt.decode(token, secret, algorithms=["HS256"])
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token expired",
        )
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token",
        )

    if not payload.get("type") or payload.get("type") != "refresh_token":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token type",
        )
    if not payload.get("sub"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token subject missing",
        )

    
    return {"user_id": payload.get("sub")}


