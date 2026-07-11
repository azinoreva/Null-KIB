import os, hashlib, json, asyncio, re
from fastapi import APIRouter, FastAPI, WebSocket, WebSocketDisconnect, HTTPException, status, Request
from pydantic import BaseModel
import redis.asyncio as aioredis
 
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse
from pathlib import Path
from app.log import logger
from app.utility.limiter import Limiter
from app.utility._redis import get_redis_client, close_redis, init_redis
from app.rules import rules
from app.utility.config import settings
from app.routers import api_router

class RateLimitMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, limiter, rules_map):
        super().__init__(app)
        self.limiter = limiter
        self.rules_map = rules_map  # endpoint -> rule
        self.pattern_rules = []  # list of (compiled regex, rule)

        for path_pattern, rule in rules_map.items():
            if "{" in path_pattern and "}" in path_pattern:
                # Convert path template to regex, e.g. /api/emergencies/{code} -> ^/api/emergencies/[^/]+$
                regex_pattern = re.escape(path_pattern)
                # Unescape braces because we need to interpret them
                regex_pattern = regex_pattern.replace("\\{", "{").replace("\\}", "}")
                regex_pattern = re.sub(r"\{[^/]+\}", "[^/]+", regex_pattern)
                regex = re.compile(r"^" + regex_pattern + r"$")
                self.pattern_rules.append((regex, rule))

    def _find_matching_rule(self, path: str):
        # 1) exact match
        if path in self.rules_map:
            return self.rules_map[path]

        # 2) template match
        for regex, rule in self.pattern_rules:
            if regex.match(path):
                return rule

        return None

    async def dispatch(self, request: Request, call_next):
        path = request.url.path

        rule = self._find_matching_rule(path)

        if rule:
            allowed, stage = await self.limiter.hit(rule, request, path)

            if not allowed:
                # Soft throttle instead of hard block
                delay = min((stage + 1) * 1.5, 6)
                await asyncio.sleep(delay)

                return JSONResponse(
                    status_code=429,
                    content={"detail": "Too many requests"}
                )
        return await call_next(request)

    async def __call__(self, scope, receive, send):
        # BaseHTTPMiddleware is built around the HTTP request/response cycle
        # and does not reliably forward websocket lifecycle messages. Without
        # this guard, a WS handshake passing through this middleware can fail
        # to reach the router at all, which surfaces as a confusing 404
        # rather than a clear error. Skip straight to the inner app for any
        # non-http scope (e.g. "websocket", "lifespan").
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        await super().__call__(scope, receive, send)


class EnforceJSONMiddleware(BaseHTTPMiddleware):
	async def dispatch(self, request: Request, call_next):
		# No request body is expected for these methods.
		if request.method in ("GET", "HEAD", "OPTIONS"):
			return await call_next(request)

		# Allow bodyless requests for methods like POST/DELETE where payload is optional.
		content_length = request.headers.get("content-length")
		transfer_encoding = request.headers.get("transfer-encoding", "")
		has_body = (
			(content_length is not None and content_length != "0")
			or "chunked" in transfer_encoding.lower()
		)
		if not has_body:
			return await call_next(request)

		content_type = request.headers.get("content-type", "").lower()
		if (
			"application/json" not in content_type
			and "+json" not in content_type
		):
			return JSONResponse(
				{"detail": "Only application/json is allowed"},
				status_code=415,
			)

		return await call_next(request)

	async def __call__(self, scope, receive, send):
		# Same reasoning as RateLimitMiddleware.__call__ above: JSON
		# content-type enforcement is meaningless for a websocket handshake
		# and BaseHTTPMiddleware isn't built to carry websocket scopes
		# through its dispatch cycle. Bypass entirely for non-http scopes.
		if scope["type"] != "http":
			await self.app(scope, receive, send)
			return
		await super().__call__(scope, receive, send)


class BodySizeLimiter:
	def __init__(self, app, max_size=200_000, timeout=5):
		self.app = app
		self.max_size = max_size
		self.timeout = timeout

	async def __call__(self, scope, receive, send):
		if scope["type"] != "http":
			return await self.app(scope, receive, send)

		total_size = 0
		responded_early = False

		async def limited_receive():
			nonlocal total_size, responded_early
			try:
				message = await asyncio.wait_for(receive(), timeout=self.timeout)
			except asyncio.TimeoutError:
				if not responded_early:
					responded_early = True
					await send({
						"type": "http.response.start",
						"status": 408,
						"headers": [(b"content-type", b"application/json")],
					})
					await send({
						"type": "http.response.body",
						"body": b'{"detail":"Request timeout"}',
					})
				return {"type": "http.disconnect"}

			if message["type"] == "http.request":
				body = message.get("body", b"")
				total_size += len(body)

				if total_size > self.max_size:
					if not responded_early:
						responded_early = True
						await send({
							"type": "http.response.start",
							"status": 413,
							"headers": [(b"content-type", b"application/json")],
						})
						await send({
							"type": "http.response.body",
							"body": b'{"detail":"Request too large"}',
						})
					return {"type": "http.disconnect"}

			return message

		await self.app(scope, limited_receive, send)

	
def create_app() -> FastAPI:
	app = FastAPI(
		title="Null-Backend",
		docs_url="/docs",
		redoc_url="/redoc"
        )
	
	# Add CORS middleware
	app.add_middleware(
		CORSMiddleware,
		allow_origins=["*"],
		allow_credentials=True,
		allow_methods=["*"],
		allow_headers=["*"],
	)

	app.add_middleware(BodySizeLimiter, max_size=20_000, timeout=5)

	app.add_middleware(EnforceJSONMiddleware)

	app.add_middleware(
    RateLimitMiddleware,
    limiter=Limiter(),
    rules_map=rules
	)
	app.include_router(api_router)

	@app.on_event("startup")
	async def startup_event():
		"""Initialize Redis on startup."""
		await init_redis(settings.redis_url)
		app.state.redis = get_redis_client()
		logger.info("Startup: Redis initialized and stored on app.state.redis")

	@app.on_event("shutdown")
	async def shutdown_event():
		"""Dispose database and Redis connections on shutdown."""
		await close_redis()
		logger.info("Shutdown: Redis connection closed")

	@app.get("/")
	async def root() -> dict:
		return {"message": "Null-Backend running", "status": "healthy"}

	return app


app = create_app()