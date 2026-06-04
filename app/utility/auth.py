import hashlib
import json
import time
from typing import Any
from uuid import uuid4

from fastapi import HTTPException, Request, Security, status, Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt
from jwcrypto import jwk, jwe
from jwcrypto.common import base64url_encode

from .config import settings


bearer_scheme = HTTPBearer(auto_error=False)


def _get_jws_secret() -> str:
	if not settings.jwe_secret:
		raise HTTPException(
			status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
			detail="JWS secret is not configured",
		)
	return settings.jwe_secret


def create_access_token(subject: str, expires_minutes: int | None = None) -> str:
	exp_minutes = expires_minutes if expires_minutes is not None else settings.jwe_exp_minutes
	secret = _get_jws_secret()
	payload: dict[str, Any] = {
		"sub": subject,
		"iat": int(time.time()),
		"exp": int(time.time()) + (exp_minutes * 60),
	}
	token = jwt.encode(payload, secret, algorithm="HS256")
	return token

async def verify_access_token(token: str) -> dict[str, Any]:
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


def _derive_encryption_key(password: str, salt: str) -> jwk.JWK:
	"""Derive JWE key from password and salt."""
	# Validate password length
	if len(password) > 15:
		raise ValueError("Password must be max 15 characters")
	
	# Combine password and salt, then hash
	combined = f"{password}:{salt}".encode("utf-8")
	key_bytes = hashlib.sha256(combined).digest()
	return jwk.JWK(kty="oct", k=base64url_encode(key_bytes))


async def create_encrypted_token(password: str) -> dict[str, Any]:
	"""
	Create a user_id and encrypt it in a JWE token.
	
	Args:
		password: Max 15 character password for encryption key
		
	Returns:
		dict with 'token' (format: v1:salt:jwe_token), 'user_id', and 'salt' keys
	"""
	if len(password) > 15:
		raise ValueError("Password must be max 15 characters")
	
	# Generate user_id
	user_id = str(uuid4())
	
	# Create versioned salt
	salt_version = "v1"
	salt = hashlib.sha256(str(uuid4()).encode()).hexdigest()[:16]
	salt_with_version = f"{salt_version}:{salt}"
	
	# Derive encryption key from password and salt
	key = _derive_encryption_key(password, salt_with_version)
	
	# Create payload with 90-day expiration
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
		"salt": salt_with_version,
	}


async def decrypt_token(token: str, password: str) -> dict[str, Any] | bool:
	"""
	Decrypt a JWE token using password and extracted salt.
	
	Args:
		token: Encrypted token in format v1:salt:jwe_token
		password: Password used during encryption
		
	Returns:
		Payload dict on success, False on decryption failure
	"""
	try:
		if len(password) > 15:
			return False
		
		# Parse token format: version:salt:jwe_token
		parts = token.split(":", 2)
		if len(parts) != 3:
			return False
		
		salt_version, salt, jwe_token = parts
		salt_with_version = f"{salt_version}:{salt}"
		
		# Derive the same encryption key using password and salt
		key = _derive_encryption_key(password, salt_with_version)
		
		# Deserialize and decrypt
		jwe_obj = jwe.JWE()
		jwe_obj.deserialize(jwe_token)
		jwe_obj.decrypt(key)
		payload = json.loads(jwe_obj.payload.decode("utf-8"))
		
		# Verify expiration
		exp = payload.get("exp")
		if not isinstance(exp, int) or exp < int(time.time()):
			return False
		
		return payload
		
	except Exception:
		return False

