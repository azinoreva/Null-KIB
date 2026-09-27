import asyncio
import random

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from fastapi.exceptions import HTTPException
from redis.asyncio import Redis

from app.models.messages import Message
from app.routes.message import (
    deliver_message,
	admit_connection,
    refresh_connection,
    release_connection,
	try_acquire_connection,
	WEBSOCKET_ADMISSION_DELAY_SECONDS,
)
from app.utility._redis import get_redis_client
from app.utility.auth import verify_access_token

router = APIRouter(prefix="", tags=["messages"])


def websocket_token(websocket: WebSocket) -> str | None:
	authorization = websocket.headers.get("authorization", "")
	if authorization.lower().startswith("bearer "):
		return authorization[7:].strip()
	return websocket.query_params.get("token")


@router.websocket("/messages/ws")
async def message_websocket(websocket: WebSocket):
	"""Outbound message socket.

	Clients push Message documents here instead of POSTing each one to
	/api/message; the server fans them out exactly the same way. The socket
	also holds the caller's single presence lease for as long as it is open, so
	/app/presence and /admin/presence/count stay meaningful.
	"""
	await asyncio.sleep(random.uniform(0, WEBSOCKET_ADMISSION_DELAY_SECONDS))
	redis: Redis = get_redis_client()
	if not await admit_connection(redis):
		await websocket.close(code=1013, reason="Connection rate limited")
		return

	token = websocket_token(websocket)
	if not token:
		await websocket.close(code=1008, reason="Missing bearer token")
		return

	try:
		user = await verify_access_token(token)
	except HTTPException:
		await websocket.close(code=1008, reason="Invalid bearer token")
		return

	await websocket.accept()
	user_id = user["sub"]

	connection_id, acquire_result = await try_acquire_connection(redis, user_id)
	if not connection_id:
		reason = "Maximum connections reached" if acquire_result == -1 else "Already connected elsewhere"
		await websocket.close(code=1013 if acquire_result == -1 else 1009, reason=reason)
		return

	try:
		while True:
			raw = await websocket.receive_json()
			# The lease is short, so every frame doubles as a keepalive.
			await refresh_connection(redis, user_id, connection_id)
			if isinstance(raw, dict) and raw.get("type") == "ping":
				await websocket.send_json({"type": "pong"})
				continue
			try:
				message = Message.model_validate(raw)
			except Exception as exc:
				await websocket.send_json({"error": f"invalid message: {exc}"})
				continue
			result = await deliver_message(message, user_id, redis)
			await websocket.send_json({"message_sent": result})
	except WebSocketDisconnect:
		return
	except Exception as exc:
		try:
			await websocket.send_json({"error": str(exc)})
		except Exception:
			pass
	finally:
		await release_connection(redis, user_id, connection_id)
