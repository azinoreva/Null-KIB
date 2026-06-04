import logging
from typing import Any, Dict
import hashlib
import hmac
import json
from datetime import datetime
from uuid import UUID

from fastapi import APIRouter, HTTPException, status, Request, Depends
import httpx
from sqlalchemy import select

from app.models.enum_list import Status
from app.models.products import ProductORM
from app.models.purchases_model import PurchaseORM
from app.utility.config import settings
from app.utility.db import AsyncSessionLocal
from app.log import logger
from app.utility._redis import get_redis_client
from redis.asyncio import Redis

router = APIRouter()

PAYSTACK_BASE_URL = "https://api.paystack.co"


def _normalize_paystack_email(email: str) -> str:
	"""Ensure Paystack always receives a syntactically valid email."""
	candidate = (email or "").strip()
	if "@" in candidate:
		return candidate
	sanitized = "".join(ch for ch in candidate if ch.isalnum()) or "customer"
	return f"{sanitized}@lifeline.local"


async def initialize_paystack_payment(
	reference: str,
	amount: int,
	email: str,
	metadata: Dict[str, Any],
) -> Dict[str, Any]:
	"""Initialize a payment with Paystack.
	
	Args:
		reference: Unique transaction reference
		amount: Amount in kobo (NGN * 100)
		email: Customer email
		metadata: Additional payment metadata
	
	Returns:
		Dict containing authorization_url and access_code
	"""
	if not settings.paystack_secret_key:
		raise HTTPException(
			status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
			detail="Paystack secret key not configured",
		)

	headers = {
		"Authorization": f"Bearer {settings.paystack_secret_key}",
		"Content-Type": "application/json",
	}

	payload = {
		"reference": reference,
		"amount": amount,
		"email": _normalize_paystack_email(email),
		"metadata": metadata,
	}

	async with httpx.AsyncClient() as client:
		response = await client.post(
			f"{PAYSTACK_BASE_URL}/transaction/initialize",
			json=payload,
			headers=headers,
		)

		if response.status_code != 200:
			raise HTTPException(
				status_code=status.HTTP_400_BAD_REQUEST,
				detail=f"Failed to initialize Paystack payment: {response.text}"
			)

		data = response.json()
		# delete this logging later
		logger.info(f"Paystack initialization response: {data}")
		if not data.get("status"):
			raise HTTPException(
				status_code=status.HTTP_400_BAD_REQUEST,
				detail=data.get("message", "Paystack payment initialization failed"),
			)

		return data.get("data", {})
def verify_paystack_signature(request_body: str, signature: str) -> bool:
	"""Verify Paystack webhook signature."""
	if not settings.paystack_secret_key:
		return False

	hash_object = hmac.new(
		settings.paystack_secret_key.encode("utf-8"),
		request_body.encode("utf-8"),
		hashlib.sha512,
	)
	computed_signature = hash_object.hexdigest()
	return hmac.compare_digest(computed_signature, signature)



@router.post("/webhooks/paystack")
async def paystack_webhook(
	request: Request,
	redis: Redis = Depends(get_redis_client)
	) -> Dict[str, str]:
	"""Handle Paystack webhook for payment confirmation."""
	# Get the raw body for signature verification
	body = await request.body()
	signature = request.headers.get("x-paystack-signature", "")

	# Verify signature
	if not verify_paystack_signature(body.decode("utf-8"), signature):
		raise HTTPException(
			status_code=status.HTTP_401_UNAUTHORIZED,
			detail="Invalid signature",
		)

	event = json.loads(body)

	if event.get("event") != "charge.success":
		return {"status": "ok"}

	data = event.get("data", {})
	# delete this later
	logger.info(f"data for purchases{data}")
	
	reference = data.get("reference")
	payment_status = data.get("status")

	if payment_status != "success" or not reference:
		return {"status": "ok"}

	# Queue the purchase completion task only for successful payments
	await redis.lpush("task_queue", json.dumps({
		"func": "complete_purchases",
		"args": {
			"data": data
		}
	}))

	return {"status": "ok"}