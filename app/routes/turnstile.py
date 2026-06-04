from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException, status, Request, Security, Path, Query
from fastapi.encoders import jsonable_encoder
from app.imports import *
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from app.utility.auth import hash_password
from app.log import logger
from pydantic import BaseModel, Field
from typing import Optional

from app.models.emergency import EmergencyCreate, EmergencyCreateResponse, EmergencyORM, EmergencyBase, Location, generate_emergency_code
from app.models.enum_list import Role
from app.models.hospitals import HospitalORM
from app.models.prefilled import PrefilledCreate
from app.models.vendor import VendorORM
from app.utility.auth import require_jwe_auth
from app.utility.db import get_session
from app.utility._redis import get_redis_client
from redis.asyncio import Redis
from app.utility.limiter import get_client_ip
import httpx, os, json


secret_key = os.getenv("TURNSTILE_SECRET_KEY")

router = APIRouter()


def _model_to_dict(model: Any) -> Dict[str, Any]:
	return jsonable_encoder(model)


def _emergency_to_response_dict(emergency: EmergencyORM, pin: str = None) -> Dict[str, Any]:
	# Return all required fields for EmergencyCreateResponse
	# Do not return the hashed security_pin; return None or mask, or remove from response
	return {
		"id": emergency.id,
		"code": emergency.code,
		"public_pin": pin if pin else "Hidden",
		"hmo_number": emergency.hmo_number,
		"hmo_company": emergency.hmo_company,
		"emergency_contacts": emergency.emergency_contacts,
		"preferred_hospitals": emergency.preferred_hospitals or []
	}
async def validate_turnstile_token(token: str, remote_ip: str | None = None) -> bool:
	"""Validate a Cloudflare Turnstile token asynchronously.

	Returns True when validation succeeds, otherwise False.
	"""
	if not token:
		return False

	if not secret_key:
		logger.warning("TURNSTILE_SECRET_KEY is not set; skipping validation")
		return False

	url = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
	data = {"secret": secret_key, "response": token}
	if remote_ip:
		data["remoteip"] = remote_ip

	try:
		async with httpx.AsyncClient(timeout=10) as client:
			resp = await client.post(url, data=data)
			resp.raise_for_status()
			result = resp.json()
			return bool(result.get("success", False))
	except httpx.RequestError as e:
		logger.error(f"Turnstile validation request error: {e}")
		return False
	except httpx.HTTPStatusError as e:
		logger.error(f"Turnstile validation HTTP error: {e}")
		return False
	
class HospitalListItem(BaseModel):
	name: str
	address: Optional[str] = None
	location: Optional[Location] = None


@router.post(
	"/emergencies",
	status_code=status.HTTP_201_CREATED,
	response_model=EmergencyCreateResponse,
	response_model_exclude={"security_pin", "id"},
	responses={
		201: {
			"description": "Emergency created successfully",
			"content": {
				"application/json": {
					"example": {
						"code": "LLA1B2C3D4",
						"hmo_number": "1234567890",
						"hmo_company": "ABC Health Insurance",
						"emergency_contacts": ["+234123456789", "0123456789"],
						"public_pin": "1234",
						"public_pin": "ABCD",
						"preferred_hospitals": [
							{
								"name": "General Hospital",
								"address": "123 Main St, Anytown",
								"location": {"latitude": 6.5244, "longitude": 3.3792},
							}
						],
						"code_was_generated": True,
					},
				}
			},
		}
	},
)

async def create_emergency(
	request: Request,
	payload: EmergencyCreate,
	session: AsyncSession = Depends(get_session),
	redis: Redis = Depends(get_redis_client)
) -> Dict[str, Any]:
	payload_data = payload.dict()
	provided_code = payload_data.get("code")
	code_was_generated = False
	generate_code = payload.generate_code_if_missing

	# Confirm turnstile before proceeding
	client_ip = get_client_ip(request)
	is_human = await validate_turnstile_token(payload.turnstile_token, remote_ip=client_ip)
	if not is_human:
		raise HTTPException(status_code=400, detail="Please complete the CAPTCHA challenge to create an emergency")

	
	if provided_code and generate_code is False:
		normalized_code = provided_code.strip().upper()
		existing_code_result = await session.execute(
			select(EmergencyORM.id).where(EmergencyORM.code == normalized_code)
		)
		if existing_code_result.scalar_one_or_none() is not None:
			raise HTTPException(
				status_code=status.HTTP_409_CONFLICT,
				detail="Emergency code already exists",
			)
		payload_data["code"] = normalized_code
	else:
		code_was_generated = True
		while True:
			generated_code = generate_emergency_code()
			existing_code_result = await session.execute(
				select(EmergencyORM.id).where(EmergencyORM.code == generated_code)
			)
			if existing_code_result.scalar_one_or_none() is None:
				payload_data["code"] = generated_code
				break

	# Check if user provided any hospital for preferred hospitals and if so send to the worker to add to hospital list if not already there and get the hospital id to add to the emergency
	if "preferred_hospitals" in payload_data:
		logger.info(f"Received preferred hospitals: {payload_data['preferred_hospitals']} and sending to worker for processing")
		await redis.lpush("task_queue", json.dumps({
			"func": "process_preferred_hospitals",
			"args": {
				"preferred_hospitals": payload_data["preferred_hospitals"],
			}
		}))


	# Hash the security_pin before saving
	if "security_pin" in payload_data:
		payload_data["security_pin"] = hash_password(payload_data["security_pin"])
	# Hash the public_pin before saving
	if "public_pin" in payload_data:
		payload_data["public_pin"] = hash_password(payload_data["public_pin"])
	payload_data.pop("turnstile_token", None)
	payload_data.pop("generate_code_if_missing", None)
	emergency = EmergencyORM(**payload_data)
	session.add(emergency)
	try:
		await session.commit()
	except IntegrityError:
		await session.rollback()
		raise HTTPException(
			status_code=status.HTTP_409_CONFLICT,
			detail="Emergency code already exists",
		)
	await session.refresh(emergency)

	data = _model_to_dict(_emergency_to_response_dict(emergency, pin=payload.public_pin if payload.public_pin else None))
	data["code_was_generated"] = code_was_generated
	await redis.lpush("task_queue", json.dumps({
			"func": "assemble_reg_codes_list_if_none",
			"args": {
				"runn": True
			}
		}))
	return data

class ResponseModel(BaseModel):
	code: str
	hmo_number: Optional[str]
	hmo_company: Optional[str]
	emergency_contacts: Optional[List[str]]
	preferred_hospitals: List[HospitalListItem] = Field(default_factory=list)

# Add the list of codes for quick checks and to avoid hitting the database repeatedly for non-existent codes. This can be stored in Redis and updated whenever a new emergency is created.
@router.get(
	"/emergencies/{code}",
	response_model=ResponseModel,
)
async def get_emergency(
	code: str = Path(..., max_length=10, description="Emergency code, max 10 characters"),
	public_pin: str = Query(..., max_length=4, description="Public PIN, max 4 characters"),
	session: AsyncSession = Depends(get_session),
	redis: Redis = Depends(get_redis_client)
) -> Dict[str, Any]:
	normalized_code = code.strip().upper()
	
	result = await session.execute(select(EmergencyORM).where(EmergencyORM.code == normalized_code))
	emergency = result.scalar_one_or_none()
	if not emergency:
		raise HTTPException(
			status_code=status.HTTP_404_NOT_FOUND,
			detail="Emergency not found",
		)

	data = _model_to_dict(_emergency_to_response_dict(emergency))

	if not public_pin or hash_password(public_pin) != emergency.public_pin:
		raise HTTPException(
			status_code=status.HTTP_403_FORBIDDEN,
			detail="Invalid public PIN",
		)
	data.pop("public_pin", None)
	data.pop("id", None)
	return data


# Add to Redis
@router.get(
	"/system/counts",
	status_code=status.HTTP_200_OK,
)
async def get_system_counts(
	session: AsyncSession = Depends(get_session),
	auth: Dict[str, Any] = Depends(require_jwe_auth),
) -> Dict[str, int]:
	roles = auth.get("roles") if isinstance(auth, dict) else None
	if not isinstance(roles, list) or Role.ADMIN.value not in roles:
		raise HTTPException(
			status_code=status.HTTP_403_FORBIDDEN,
			detail="Not accessible",
		)

	emergencies_count = await session.scalar(select(func.count()).select_from(EmergencyORM))
	vendors_count = await session.scalar(select(func.count()).select_from(VendorORM))
	hospitals_count = await session.scalar(select(func.count()).select_from(HospitalORM))

	return {
		"emergencies": emergencies_count or 0,
		"vendors": vendors_count or 0,
		"hospitals": hospitals_count or 0,
	}


# Add to Redis
@router.get(
	"/system/visitors",
	status_code=status.HTTP_200_OK,
)
async def get_visitors_stats(
	auth: Dict[str, Any] = Depends(require_jwe_auth),
) -> Dict[str, int]:
	roles = auth.get("roles") if isinstance(auth, dict) else None
	if not isinstance(roles, list) or Role.ADMIN.value not in roles:
		raise HTTPException(
			status_code=status.HTTP_403_FORBIDDEN,
			detail="Not accessible",
		)

	return {
		"today": 0,
		"this_week": 0,
		"this_month": 0,
	}




@router.post("/register-prefilled-user", response_model=dict)
async def register_prefilled_user(
	request: Request,
	payload: PrefilledCreate,
	redis: Redis = Depends(get_redis_client)
) -> dict:
	# Confirm turnstile before proceeding
	client_ip = get_client_ip(request)
	is_human = await validate_turnstile_token(payload.turnstile_token, remote_ip=client_ip)
	if not is_human:
		raise HTTPException(status_code=400, detail="Please complete the CAPTCHA challenge to create an emergency")
	payload_data = payload.dict()
	payload_data.pop("turnstile_token", None)
	
	await redis.lpush("task_queue", json.dumps({
		"func": "process_prefilled_user",
		"args": {
			"data": payload_data,
		}
	}))
	return {"message": "Registration is being processed"}



