import asyncio, os, re, time
from contextlib import asynccontextmanager
from uuid import uuid4
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel
import redis.asyncio as aioredis

from fastapi.middleware.cors import CORSMiddleware
from starlette.responses import JSONResponse
from starlette.middleware.sessions import SessionMiddleware
from starlette.types import ASGIApp, Scope, Receive, Send
from pathlib import Path
from app.log import logger, redact
from app.utility.auth import identify_token_sub
from app.utility.limiter import Limiter
from app.utility._redis import get_redis_client, close_redis, init_redis
from app.rules import rules
from app.utility.config import settings
from app.routers import api_router
from app.database.db import check_db, get_db, close_db, init_db
from app.utility.bans import load_bans_into_redis
from app.database.sweeper import stop_sweeper, start_sweeper, prune_orphan_comments
from app.database.mark_read_batch import start_mark_read_writer, stop_mark_read_writer
from app.routes.media import start_media_worker, stop_media_worker
from app.utility.update_feed_cache import update_feed_cache
from app.utility.presence_cache import presence_cache
from app.operator_console import router as operator_console_router, mount_static as mount_console_static, session_signing_key


class CustomTimeoutException(Exception):
    """Internal exception to trigger a 408 response cleanly."""
    pass


class CustomPayloadTooLargeException(Exception):
    """Internal exception to trigger a 413 response cleanly."""
    pass


class RequestLoggingMiddleware:
    """Log request lifecycle metadata without reading or logging request data."""

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request = Request(scope, receive=receive)
        supplied_request_id = request.headers.get("x-request-id", "")
        request_id = (
            supplied_request_id
            if re.fullmatch(r"[A-Za-z0-9_-]{1,64}", supplied_request_id)
            else uuid4().hex
        )
        request.state.request_id = request_id
        started = time.perf_counter()
        status_code = 500

        async def tracking_send(message):
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = message["status"]
                headers = list(message.get("headers", []))
                headers.append((b"x-request-id", request_id.encode("ascii")))
                message = {**message, "headers": headers}
            await send(message)

        try:
            await self.app(scope, receive, tracking_send)
        except Exception:
            logger.exception(
                "Unhandled request error request_id=%s method=%s path=%s status=%s duration_ms=%.1f",
                request_id,
                request.method,
                request.url.path,
                status_code,
                (time.perf_counter() - started) * 1000,
            )
            raise
        finally:
            logger.info(
                "Request completed request_id=%s method=%s path=%s status=%s duration_ms=%.1f",
                request_id,
                request.method,
                request.url.path,
                status_code,
                (time.perf_counter() - started) * 1000,
            )


class RateLimitMiddleware:
    def __init__(self, app: ASGIApp, limiter, rules_map):
        self.app = app
        self.limiter = limiter
        self.rules_map = rules_map
        self.pattern_rules = []

        for path_pattern, rule in rules_map.items():
            if "{" in path_pattern and "}" in path_pattern:
                regex_pattern = re.escape(path_pattern)
                regex_pattern = regex_pattern.replace("\\{", "{").replace("\\}", "}")
                regex_pattern = re.sub(r"\{[^/]+\}", "[^/]+", regex_pattern)
                regex = re.compile(r"^" + regex_pattern + r"$")
                self.pattern_rules.append((regex, rule))

    def _find_matching_rule(self, path: str):
        if path in self.rules_map:
            return self.rules_map[path]
        for regex, rule in self.pattern_rules:
            if regex.match(path):
                return rule
        return None

    async def __call__(self, scope: Scope, receive: Receive, send: Send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request = Request(scope, receive=receive)
        path = request.url.path
        rule = self._find_matching_rule(path)

        if rule:
            # Key per-account when a bearer token is present. The middleware
            # runs before the route's auth dependency, so identify_token_sub
            # does the signature-verified decode here and primes
            # request.state.user_id for limiter.get_identifier. Unauthenticated
            # (or invalid-token) requests fall back to IP+UA keying.
            auth_header = request.headers.get("authorization", "")
            if auth_header.lower().startswith("bearer "):
                sub = identify_token_sub(auth_header[len("bearer "):])
                if sub:
                    request.state.user_id = sub
            allowed, stage = await self.limiter.hit(rule, request, path)
            if not allowed:
                response = JSONResponse(
                    status_code=429,
                    content={"detail": "Too many requests"}
                )
                await response(scope, receive, send)
                return

        if path == "/api/auth/server-entry":
            try:
                await asyncio.wait_for(self.app(scope, receive, send), timeout=10)
            except asyncio.TimeoutError:
                response = JSONResponse({"detail": "Request timed out"}, status_code=504)
                await response(scope, receive, send)
            return

        await self.app(scope, receive, send)


class EnforceJSONMiddleware:
    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request = Request(scope, receive=receive)

        # The server-rendered admin console (/console/*) submits
        # application/x-www-form-urlencoded forms, not JSON, so those
        # routes are exempt from the JSON-only requirement.
        if request.url.path.startswith("/console/"):
            await self.app(scope, receive, send)
            return

        if request.method not in ("GET", "HEAD", "OPTIONS"):
            content_length = request.headers.get("content-length")
            transfer_encoding = request.headers.get("transfer-encoding", "")
            has_body = (
                (content_length is not None and content_length != "0")
                or "chunked" in transfer_encoding.lower()
            )

            if has_body:
                content_type = request.headers.get("content-type", "").lower()
                if (
                    "application/json" not in content_type
                    and "+json" not in content_type
                ):
                    response = JSONResponse(
                        {"detail": "Only application/json is allowed"},
                        status_code=415,
                    )
                    await response(scope, receive, send)
                    return

        await self.app(scope, receive, send)


class BodySizeLimiter:
    """
    Enforces a max size + read timeout on the *inbound request body only*.

    Important: `receive()` is reused by ASGI for more than just body chunks.
    Once the body has been fully read, downstream code (e.g. Starlette's
    StreamingResponse / EventSourceResponse for SSE, or the disconnect
    listener that wraps every response) keeps calling `receive()` to detect
    client disconnects. For an SSE endpoint that connection can legitimately
    sit open for minutes or hours. If we keep wrapping that call in our
    request-body timeout, we kill the stream a few seconds in for no reason.

    So: apply the timeout/size checks strictly while `body_done` is False.
    Once the body is fully consumed (or there was never a body — GET/SSE
    subscribe requests), pass `receive()` straight through untouched.

    We also track whether a response has already started, so that if the
    timeout/size exception fires *after* the downstream app already began
    sending a response (e.g. mid-SSE-stream), we don't attempt to originate
    a second response and blow up ASGI's response-start invariant.
    """

    def __init__(self, app: ASGIApp, max_size=8_000, timeout=5):
        self.app = app
        self.max_size = max_size
        self.timeout = timeout

    async def __call__(self, scope: Scope, receive: Receive, send: Send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        total_size = 0

        max_size = self.max_size
        body_done = False

        async def limited_receive():
            nonlocal total_size, body_done

            if body_done:
                # No longer reading the request body - this is disconnect
                # monitoring (e.g. SSE) or a repeat call after body end.
                # Let it block/behave normally, no timeout applied.
                return await receive()

            try:
                message = await asyncio.wait_for(receive(), timeout=self.timeout)
            except asyncio.TimeoutError:
                raise CustomTimeoutException()

            if message["type"] == "http.request":
                body = message.get("body", b"")
                total_size += len(body)
                if total_size > max_size:
                    body_done = True
                    raise CustomPayloadTooLargeException()
                if not message.get("more_body", False):
                    body_done = True
            elif message["type"] == "http.disconnect":
                body_done = True

            return message

        response_started = False

        async def tracking_send(message):
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracking_send)
        except CustomTimeoutException:
            logger.warning("Request body read timed out")
            if response_started:
                # Too late to send a fresh response (e.g. mid SSE-stream).
                # Let it propagate; Uvicorn logs it and drops the connection.
                raise
            response = JSONResponse({"detail": "Request timeout"}, status_code=408)
            await response(scope, receive, send)
        except CustomPayloadTooLargeException:
            logger.warning("Request body exceeded configured size limit")
            if response_started:
                raise
            response = JSONResponse({"detail": "Request too large"}, status_code=413)
            await response(scope, receive, send)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # startup, in dependency order: Redis, then the database, then the
    # background workers that use both.
    await init_redis(settings.redis_url)
    app.state.redis = get_redis_client()
    logger.info("Startup: Redis initialized and stored on app.state.redis")
    await init_db()
    await check_db()
    # Rebuild the Redis ban set from the DB: the DB is the durable record,
    # Redis is the hot list that passport checks bounce against.
    banned = await load_bans_into_redis()
    logger.info("Startup: ban list synced into Redis (%s banned user ids)", banned)
    # The sweeper deletes DB rows before their LMDB comments; a crash between
    # the two leaves orphaned comment lists. Reconcile on boot so nothing
    # survives a crash forever.
    orphans = await prune_orphan_comments()
    if orphans:
        logger.info("Startup: pruned %s orphaned LMDB comment lists", orphans)
    await start_sweeper()
    await start_media_worker()
    await start_mark_read_writer()

    yield

    # shutdown, before close_redis: the writer drains while Redis and the DB are still up
    await stop_mark_read_writer()
    await stop_media_worker()
    await stop_sweeper()
    update_feed_cache.close()
    presence_cache.close()
    await close_db()
    await close_redis()
    logger.info("Shutdown: Redis connection closed")


def create_app() -> FastAPI:
    app = FastAPI(
        title="Null-Backend",
        docs_url="/docs",
        redoc_url="/redoc",
        lifespan=lifespan,
    )

    app.add_middleware(
        SessionMiddleware,
        secret_key=session_signing_key(),
        session_cookie="null_admin_session",
        max_age=24 * 60 * 60,
        path="/console",
        same_site="strict",
        https_only=os.getenv("ADMIN_COOKIE_HTTPS_ONLY", "true").lower() != "false",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.add_middleware(RequestLoggingMiddleware)

    # Middleware execution order runs from bottom-to-top
    app.add_middleware(
        RateLimitMiddleware,
        limiter=Limiter(),
        rules_map=rules
    )
    app.add_middleware(EnforceJSONMiddleware)
    app.add_middleware(BodySizeLimiter, max_size=8_000, timeout=5)

    app.include_router(api_router)
    mount_console_static(app)
    app.include_router(operator_console_router)

    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException):
        logger.warning(
            "HTTP error request_id=%s method=%s path=%s status=%s error_type=%s",
            getattr(request.state, "request_id", "unknown"),
            request.method,
            request.url.path,
            exc.status_code,
            type(exc).__name__,
        )
        headers = dict(exc.headers or {})
        return JSONResponse(status_code=exc.status_code, content={"detail": redact(exc.detail)}, headers=headers)

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request, exc: RequestValidationError):
        logger.warning(
            "Request validation failed request_id=%s method=%s path=%s error_count=%s",
            getattr(request.state, "request_id", "unknown"),
            request.method,
            request.url.path,
            len(exc.errors()),
        )
        return JSONResponse(status_code=422, content={"detail": redact(exc.errors())})

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception):
        logger.exception(
            "Unhandled application exception request_id=%s method=%s path=%s",
            getattr(request.state, "request_id", "unknown"),
            request.method,
            request.url.path,
            exc_info=exc,
        )
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal server error", "request_id": getattr(request.state, "request_id", "unknown")},
        )

    @app.get("/")
    async def root() -> dict:
        return {"message": "Null-Backend running", "status": "healthy"}

    return app


app = create_app()
