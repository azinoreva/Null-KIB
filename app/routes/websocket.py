import asyncio
import json
import random

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from fastapi.exceptions import HTTPException
from redis.asyncio import Redis

from app.models.messages import Message
from app.routes.message import (
	deliver_message,
	admit_connection,
	pending_message_payloads,
	refresh_connection,
	release_connection,
	stream_key,
	stream_tail_id,
	try_acquire_connection,
	WEBSOCKET_ADMISSION_DELAY_SECONDS,
)
from app.utility._redis import get_redis_client
from app.utility.auth import verify_access_token

router = APIRouter(prefix="", tags=["messages"])

# How long the inbound reader waits on XREAD before looping. Must stay under
# the shared client's socket_timeout (60s) so a reply always arrives in time.
STREAM_BLOCK_MS = 1000


def websocket_token(websocket: WebSocket) -> str | None:
	authorization = websocket.headers.get("authorization", "")
	if authorization.lower().startswith("bearer "):
		return authorization[7:].strip()
	return websocket.query_params.get("token")


async def _pump_inbound(
	redis: Redis,
	user_id: str,
	connection_id: str,
	cursor: str,
	outbox: asyncio.Queue,
) -> None:
	"""Move messages out of the user's Redis stream and into [outbox].

	`deliver_message` and `deliver_inbound` already XADD to this stream, but
	nothing ever read it, which is why inbound delivery used to require polling
	GET /api/messages. Reading it here is what makes the socket deliver.
	"""
	stream = stream_key(user_id)
	while True:
		entries = await redis.xread({stream: cursor}, count=50, block=STREAM_BLOCK_MS)
		for _stream_name, messages in entries:
			for _message_id, fields in messages:
				payload = fields.get("payload")
				if payload is not None:
					outbox.put_nowait(payload)
			# Advance past everything just read, even if a payload was skipped.
			cursor = messages[-1][0]
		if entries:
			await refresh_connection(redis, user_id, connection_id)


@router.websocket("/messages/ws")
async def message_websocket(websocket: WebSocket):
	"""Bidirectional message socket.

	Clients push Message documents here instead of POSTing each one to
	/api/message; the server fans them out exactly the same way. The socket
	also holds the caller's single presence lease for as long as it is open, so
	/app/presence and /admin/presence/count stay meaningful.

	Inbound, messages held for this user are pushed back down the same socket
	as `{"message": <MessageEmit>}`: first whatever is still queued from a
	previous session, then live off the user's Redis stream. The recipient
	clears the server's copy with POST /api/messages/ack only once the message
	has been persisted locally, so nothing is dropped on a dropped socket.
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

	outbox: asyncio.Queue = asyncio.Queue()
	tasks: list[asyncio.Task] = []

	async def writer() -> None:
		"""The socket's only writer.

		The backlog flush and the live reader both feed one queue so two tasks
		never write frames at once and interleave them.
		"""
		while True:
			payload = await outbox.get()
			try:
				await websocket.send_json({"message": json.loads(payload)})
			except (json.JSONDecodeError, TypeError):
				# One malformed row must not take the connection down.
				await websocket.send_json({"error": f"invalid queued message: {payload[:200]}"})

	async def reader() -> None:
		"""Frames the client sends: keepalives and outbound messages."""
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

	try:
		# Pin the stream cursor before reading the backlog, so anything that
		# lands mid-flush is still replayed by the live reader. The overlap may
		# re-send a message the client already has; it acks by id, so that is
		# harmless.
		cursor = await stream_tail_id(redis, user_id)
		for payload in await pending_message_payloads(redis, user_id):
			outbox.put_nowait(payload)

		tasks = [
			asyncio.create_task(reader()),
			asyncio.create_task(_pump_inbound(redis, user_id, connection_id, cursor, outbox)),
			asyncio.create_task(writer()),
		]
		await asyncio.gather(*tasks)
	except WebSocketDisconnect:
		return
	except asyncio.CancelledError:
		return
	except Exception as exc:
		try:
			await websocket.send_json({"error": str(exc)})
		except Exception:
			pass
	finally:
		for task in tasks:
			task.cancel()
		await asyncio.gather(*tasks, return_exceptions=True)
		await release_connection(redis, user_id, connection_id)
