# Null KIB Backend

An asynchronous Python backend for a **federated messaging and public-updates service**.
It exposes a FastAPI application to browser and mobile clients over HTTP, WebSockets and
Server-Sent Events, stores durable data in **SQL** (SQLite locally, PostgreSQL in production),
keeps short-lived coordination state in **Redis**, and exchanges Ed25519-signed messages with
other KIB servers.

| | |
|---|---|
| **Framework** | FastAPI, Uvicorn, Pydantic 2 |
| **Durable storage** | SQLAlchemy 2 (async) + Alembic. SQLite for development, PostgreSQL for production. Switching is one environment variable. |
| **Ephemeral state** | Redis (challenges, sessions, presence, rate limits, live delivery stream, annotator queue) |
| **Client auth** | Ed25519 *passport* + one-time challenge, then HS256 JWT access/refresh tokens |
| **Server-to-server** | Ed25519-signed envelopes over HTTP, escalating to a persistent WebSocket under load |
| **Realtime** | Per-user WebSocket (messages), SSE (annotator feed) |

> **Read this first:** Redis is still required. It is not a cache here, it holds sign-in
> challenges, refresh sessions, presence and the live delivery stream. See [Storage](#4-storage)
> for exactly what lives where and what happens if Redis is lost.

---

## Contents

1. [Concepts](#1-concepts)
2. [Architecture](#2-architecture)
3. [Repository layout](#3-repository-layout)
4. [Storage](#4-storage)
5. [Setup](#5-setup)
6. [Configuration](#6-configuration)
7. [Authentication and tokens](#7-authentication-and-tokens)
8. [Messaging](#8-messaging)
9. [Federation](#9-federation)
10. [Updates, comments and annotation](#10-updates-comments-and-annotation)
11. [Media signed URLs](#11-media-signed-urls)
12. [Admin](#12-admin)
13. [HTTP and WebSocket API reference](#13-http-and-websocket-api-reference)
14. [Request pipeline, limits and rate limiting](#14-request-pipeline-limits-and-rate-limiting)
15. [Lifecycle and background tasks](#15-lifecycle-and-background-tasks)
16. [Logging](#16-logging)
17. [Deployment](#17-deployment)
18. [Development and testing](#18-development-and-testing)
19. [Security notes and known gaps](#19-security-notes-and-known-gaps)
20. [Troubleshooting](#20-troubleshooting)

---

## 1. Concepts

| Term | Meaning |
|---|---|
| **Passport** | A signed token issued by the central *Null Service*: `base64url(payload).hex(signature)`. Payload has `typ="passport"`, `v=1`, `sub` (user id), `pub` (user's Ed25519 public key, base64url), `exp`. Proves who a user is without this server holding a password. |
| **Challenge** | 32 random bytes this server sends after verifying a passport. The client signs them with its private key to prove it owns the `pub` in the passport. Single use, 60 s lifetime. |
| **Session** | An access token plus a refresh token minted after a successful challenge. |
| **Message** | An end-to-end opaque string (≤ 10,000 chars) addressed to up to 1,000 recipients. The server never interprets the body. |
| **Inbox** | The server-side buffer of messages a recipient has not yet acknowledged. |
| **Update** | A *public*, unencrypted post. Not a message. Annotated before it appears in feeds. |
| **Annotator** | A special automated account that categorises and safety-labels updates. Has its own token type. |
| **Peer** | Another KIB server this server can deliver to, identified by `serverId`, `serverUrl` and an Ed25519 `publicKey`. |
| **Directory** | A separate application that publishes the canonical peer list. This server caches it. |
| **Envelope** | The signed wrapper around a message travelling between servers. |

---

## 2. Architecture

```text
                       ┌──────────────────────────────────────────┐
  clients ─ HTTP ────▶ │  FastAPI app (one or more Uvicorn workers) │ ◀── HTTP / WS ──▶ peer servers
  clients ─ WebSocket ▶ │                                          │
  annotator ─ SSE ───▶ │  middleware → routers → stores            │ ──▶ directory (HTTP GET)
                       └───────────────┬───────────────┬──────────┘
                                       │               │
                           ┌───────────▼──────┐  ┌─────▼──────────────────────┐
                           │ SQL (SQLAlchemy) │  │ Redis                       │
                           │ durable, queried │  │ ephemeral, high-churn,      │
                           │ SQLite / Postgres│  │ cross-worker coordination   │
                           └──────────────────┘  └─────────────────────────────┘
```

**The rule for where data lives:** if a user would be upset to lose it, or if it needs to be
queried by more than its key, it is in **SQL**. If it expires in seconds or minutes, changes
constantly, or exists to coordinate workers, it is in **Redis**.

### Request flow (outermost first)

```text
BodySizeLimiter → EnforceJSON → RateLimit → RequestLogging → CORS → router → dependencies → handler
```

Starlette runs the *last-added* middleware first, so the order above is the reverse of the
`add_middleware` calls in `app/main.py`. WebSocket scopes skip the HTTP-only middleware and
enforce their own admission control inside the route.

### Message delivery at a glance

```mermaid
sequenceDiagram
    participant A as Sender
    participant S as This server
    participant D as SQL
    participant R as Redis
    participant B as Recipient socket
    A->>S: POST /api/message
    S->>D: store body and inbox rows, commit
    S->>R: XADD to each recipient stream
    R-->>S: socket pump reads stream
    S-->>B: push message over WebSocket
    B->>S: POST /api/messages/ack
    S->>D: delete inbox rows and orphaned bodies
```

SQL is written **first**. If Redis fails afterwards the message is still safe in the inbox and
reaches the recipient by pull or on reconnect.

---

## 3. Repository layout

```text
app/
  main.py                 App factory, middleware, exception handlers, startup/shutdown
  routers.py              Mounts every router under /api
  rules.py                Per-path rate-limit rules
  log.py                  Logger with secret redaction
  db/
    engine.py             Async engine, session factory, SQLite pragmas, check_db()
    models.py             SQLAlchemy tables (see Storage)
    message_store.py      All SQL for the message inbox
    sweeper.py            Deletes expired rows every 60 s
  models/                 Pydantic request/response/wire models
    messages.py  updates.py  federation.py  safe_base_model.py ...
  routes/
    authorisations.py     Passport entry + challenge answer
    message.py            Send, pull, ack, presence, delivery, Redis presence scripts
    websocket.py          User WebSocket
    federation.py         Signed server-to-server ingress (HTTP + WS)
    updates.py            Posts, feed, comments, progress, annotator SSE
    annotator.py          Annotator login/refresh
    admin.py              Admin login + presence count
    media.py              Signed upload/download URLs
  utility/
    auth.py               Token creation/verification, sessions, passport check
    config.py             Environment-backed Settings (read once at import)
    federation_crypto.py  Envelope signing, verification, replay defence
    peers.py              Peer directory, peer cache, outbound sockets, escalation
    limiter.py            Rate limiter, OTP limiter, upload quota helpers
    lua_script.py         Staged rate-limit Lua script
    media_token.py        Media token encode/verify (dependency-free, shareable)
    _redis.py             Redis client lifecycle
alembic/                  Migration environment (env.py) and versions/
tests/                    Automated tests
scripts/                  Key generation and the bot/load harness
```

---

## 4. Storage

### 4.1 SQL (durable)

The tables, created by Alembic in production (`init_db.create_all` also patches the schema at startup).

| Table | Holds | Key columns / indexes |
|---|---|---|
| `message_bodies` | One row per message: the payload, stored **once** even for 1,000 recipients | PK `body_id` (server-generated UUID), index `expires_at` |
| `inbox` | One row per (recipient, message): what each user has not acknowledged | PK `seq`, unique `(recipient_id, message_id)`, index `(recipient_id, seq)`, FK → `message_bodies` **ON DELETE CASCADE** |
| `peers` | Cached federation directory | PK `server_id`, `server_url`, `public_key`, `last_seen` |
| `updates` | Public posts, their annotation, **and** their four counters (views, likes, follows, dislikes) | PK `seq`, unique `update_id`, indexes on `(annotated, seq)`, `(annotated, category, seq)`, `(annotated, hashtag, seq)`, `(user_id, seq)`, `expires_at` |
| `update_views` | "This user has viewed this update" markers | Composite PK `(update_id, user_id)`, FK **CASCADE** |
| `banned_users` | The durable ban list (Redis mirrors the user_ids) | PK `user_id` |
| `reported_posts` | One report per (post, reporter); user-submitted, waiting for admin review | Composite PK `(update_id, reporter)`, FK `update_id` **CASCADE** |
| `invite_pins` | Hashed invite pins for private servers (permanent or single-use) | PK `pin_id`, index `pin_hash`; only the SHA-256 of each pin is stored |

**Why `body_id` is server-generated:** the client-supplied `messageId` is only unique per
sender. Using it as a shared key would let one sender overwrite another's message body.

**Expiry.** Only `updates` and `message_bodies` have `expires_at`. SQL children are removed by
`ON DELETE CASCADE`; the sweeper also removes LMDB comments for expired updates. Reads always
filter `expires_at > now`, so an expired-but-unswept row is never served.

| Data | Lifetime |
|---|---|
| Message bodies and inbox rows | 7 days from delivery, or until acknowledged by every recipient |
| Updates and views | `UPDATE_EXPIRATION` (default 7 days) from the last annotation **or comment**; active threads keep their post alive |
| Update comments | LMDB list keyed by update ID; removed when the update is deleted or expires |

### 4.2 Redis (ephemeral)

| Purpose | Key pattern | Lifetime |
|---|---|---|
| Sign-in challenge | `null:auth:challenge:{id}` | 60 s, consumed with `GETDEL` |
| Refresh sessions | `refresh:{id}` | Refresh lifetime |
| Revoked sessions | `blocked_jti:{jti}` | 30 days |
| Invitation rows | `invitation:{user_id}` | 30 min |
| Rate limiter | `rl:{path}:{identifier}:s|c|r` | Window length |
| Server-entry limiter | `auth:server-entry:{hash}` | 60 s |
| OTP/SMS limiter | `sms:limit:phone:*`, `sms:limit:ip:*` | 10 min / 1 h |
| Live delivery stream | `stream:messages:{user_id}` | Capped at ≈ 1,000 entries |
| Presence | `online:users` (zset of lease expiries) | Pruned by score |
| WebSocket caps | `websocket:active`, `websocket:opened`, `websocket:conn`, `websocket:user:{id}`, `websocket:admission`, `federation:ws:admission` | Lease / connect time / window |
| Federation REST window | `s2s:rest:{server_id}` | 2 × window |
| Federation socket claim | `s2s:ws:{server_id}` | 2 × idle timeout |
| Replay nonces | `s2s:nonce:{sender_id}` | `FEDERATION_NONCE_TTL_SECONDS` |
| Annotator queue | `updates:annotator` + consumer group `annotators` | Until acknowledged |

### 4.3 What happens if Redis is lost

| Lost | Consequence |
|---|---|
| Challenges, sessions, presence, rate-limit counters, nonces | Self-healing. Users sign in again; counters restart. |
| Live stream | Connected clients miss live pushes until they reconnect; the backlog flush then replays everything still in the SQL inbox. **No message is lost.** |
| Annotator queue | Posts already written but not yet annotated are **not re-queued** and stay unannotated (invisible in feeds) until they expire. |

Messages and posts are never only in Redis. Configure Redis persistence anyway ([Deployment](#17-deployment)).

### 4.4 Database portability rules

These keep "swap the URL" true. Follow them in every new table or query.

1. **No dialect imports.** Never import `sqlalchemy.dialects.*`: no `JSONB`, `ARRAY`, `ON CONFLICT`, `LISTEN/NOTIFY`, `SKIP LOCKED`.
2. **No raw SQL.** SQLAlchemy expression API only.
3. **Timestamps are integer epoch seconds.** No timezone handling anywhere.
4. **IDs are `String(36)`**, not native UUID columns.
5. **Schema changes go through Alembic only.** Never `create_all` in production. `render_as_batch=True` is set so SQLite can run `ALTER`.
6. **A failed statement poisons a Postgres transaction.** Anything that expects an `IntegrityError` (a duplicate guard) must run in its own transaction, as `mark_update_read` and `store_message` do.
7. **Test on Postgres before shipping.** SQLite is lenient about types and string lengths and will pass things Postgres rejects.

---

## 5. Setup

### Requirements

- Python 3.10+
- Redis reachable at `REDIS_URL`
- SQLite 3.35+ (for `DELETE … RETURNING`; any current Python build) or PostgreSQL

### Install

```bash
python3 -m venv venv
source venv/bin/activate            # Windows: .\venv\Scripts\Activate.ps1
pip install --upgrade pip
pip install -r requirements.txt
pip install "sqlalchemy[asyncio]" aiosqlite asyncpg alembic
```

### Keys and secrets

```bash
# Session-token signing secret
python -c "import secrets; print(secrets.token_urlsafe(48))"

# Media signing seed (64 hex characters = raw 32-byte Ed25519 seed)
python -c "import secrets; print(secrets.token_hex(32))"

# Federation keypair (writes federation_private_key.pem / federation_public_key.pem)
python scripts/create_federation_keys.py
base64 -w0 federation_private_key.pem   # value for FEDERATION_PRIVATE_KEY
```

### Minimal `.env`

```dotenv
# --- required ---
JWE_SECRET=<long random string>
NULL_SERVICE_PUBLIC_KEY=<base64 of the Null Service Ed25519 public PEM>
SERVER_ID=<unique id for this server>
REDIS_URL=redis://localhost:6379
DATABASE_URL=sqlite+aiosqlite:///./null.db

# --- admin / annotator accounts ---
ADMIN_USERNAME=<choose>
ADMIN_PASSWORD=<long random>
ANOTATOR_ID=annotator_1          # (sic) the variable name is spelled this way
ANOTATOR_PASSWORD=<long random>

# --- optional features ---
UPLOAD_PRIVATE_KEY=<64 hex chars>
MEDIA_URL=https://media.example.com
SERVER_NAME=Null-Official
FEDERATION_PRIVATE_KEY=<base64 PEM>
FEDERATION_PUBLIC_KEY=<base64 PEM>
DIRECTORY_URL=https://directory.example.com/servers
SERVER_PUBLIC_URL=https://this-server.example.com
```

`.env` must never be committed. Add it to `.gitignore`. If any value has ever been shared or
committed, treat it as compromised and rotate it.

### Create the schema, then run

```bash
alembic init -t async alembic        # first time only; then keep our alembic/env.py
alembic revision --autogenerate -m "baseline"
alembic upgrade head

uvicorn app.main:app --reload        # development
```

Open `http://127.0.0.1:8000/docs` for the generated OpenAPI UI. The health route is `GET /`:

```json
{"message":"Null-Backend running","status":"healthy"}
```

It confirms the process is serving, **not** that Redis or the database are reachable.

---

## 6. Configuration

`app/utility/config.py` builds an immutable `Settings` object **at import time**. Restart the
process after changing the environment.

### 6.1 Identity, auth and database

| Variable | Default | Purpose |
|---|---|---|
| `DATABASE_URL` | `sqlite+aiosqlite:///./null.db` | SQLAlchemy URL. Production: `postgresql+asyncpg://user:pass@host:5432/null`. **This is the only line that changes between environments.** |
| `REDIS_URL` | `redis://localhost:6379` | Redis connection |
| `JWE_SECRET` | *(empty)* | HS256 secret for access, refresh, annotator and admin tokens. Empty ⇒ token routes return 500. |
| `JWE_ISSUER` | `Null-Backend` | Retained setting |
| `JWE_EXP_MINUTES` | `60` | Default lifetime for tokens created without an explicit one (admin tokens) |
| `NULL_SERVICE_PUBLIC_KEY` | *(empty)* | Base64 of the Null Service Ed25519 public **PEM**; verifies passports. Falls back to `null_service_public_key.pem` beside the repo. |
| `SERVER_ID` | `server_2` | This server's identity in federation. **Set a unique value.** |
| `SERVER_NAME` | `Null-Official` | Display name; also the media URL path segment |
| `SERVER_TYPE` | `public` | `public` or `private` (see [gaps](#19-security-notes-and-known-gaps)) |
| `PASSWORD_SALT` | *(empty)* | Fixed salt for server-side hashing helpers |
| `INVITATION_JWS_KEY` | *(empty)* | Signs short-lived invitation tokens |
| `ROOT_PASSWORD` | *(empty)* | Input for the root-user bootstrap script |
| `SERVER_PRIVATE_KEY`, `SERVER_PUBLIC_KEY` | *(empty)* | Base64 Ed25519 PEM for `sign_user_id`; not used by any currently mounted route |
| `AUTHORITY_PRIVATE_KEY` | *(empty)* | Loaded as `settings.signing_key`; not used by current routes |
| `ADMIN_USERNAME`, `ADMIN_PASSWORD` | *(unset)* | Admin credentials. **Unset ⇒ nobody can log in as admin.** |
| `ANOTATOR_ID`, `ANOTATOR_PASSWORD` | *(unset)* | Annotator credentials (note the spelling) |

### 6.2 Federation

| Variable | Default | Purpose |
|---|---|---|
| `FEDERATION_PRIVATE_KEY` / `FEDERATION_PUBLIC_KEY` | *(empty)* | Base64 Ed25519 PEM. Falls back to `federation_*_key.pem` beside the repo. A different key domain from sessions: leaking it cannot mint users. |
| `DIRECTORY_URL` | *(empty)* | Directory endpoint to merge peers from. Empty ⇒ no refresh. |
| `SERVER_PUBLIC_URL` | *(empty)* | Published as this server's own entry. Empty ⇒ this server is left out of its own directory response. |
| `DIRECTORY_REFRESH_SECONDS` | `86400` | Refresh interval, clamped to ≥ 60 |
| `DIRECTORY_TIMEOUT_SECONDS` | `10` | Directory HTTP timeout |
| `S2S_REST_THRESHOLD` | `5` | Sends per window before escalating REST → WebSocket |
| `S2S_REST_WINDOW_SECONDS` | `60` | Trailing window for that count |
| `S2S_WS_ENABLED` | `1` | `0`/`false` disables escalation |
| `S2S_WS_IDLE_SECONDS` | `300` | Idle time before a peer socket is closed |
| `S2S_WS_IDLE_SWEEP_SECONDS` | `15` | Sweeper interval |
| `S2S_WS_CONNECT_TIMEOUT` | `5` | Peer socket connect timeout |
| `FEDERATION_CLOCK_SKEW_SECONDS` | `60` | Accepted envelope timestamp skew (± this) |
| `FEDERATION_NONCE_TTL_SECONDS` | `300` | Replay-nonce retention. Keep it ≥ the skew. |

### 6.3 Messaging, updates and media

These are read directly with `os.environ`, outside `Settings`.

| Variable | Default | Purpose |
|---|---|---|
| `PROTOCOL_VERSION` | `1` | Stamped on every emitted message |
| `PRESENCE_TTL_SECONDS` | `20` | User presence lease |
| `WEBSOCKET_MAX_CONNECTIONS` | `1000` | Global cap on user sockets. At the cap the **oldest** sockets are dropped to make room; new sockets are not refused |
| `WEBSOCKET_ADMISSION_LIMIT` | `100` | Socket opens allowed per window |
| `WEBSOCKET_ADMISSION_WINDOW_SECONDS` | `10` | That window |
| `WEBSOCKET_ADMISSION_DELAY_SECONDS` | `0.1` | Random jitter before admission, to smooth reconnect storms |
| `FEDERATION_WS_ADMISSION_LIMIT` | `1000` | Inbound link-socket opens allowed per window |
| `UPDATE_EXPIRATION` | `604800` | Update lifetime in seconds |
| `UPDATE_CACHE_DIR` | `data/update_cache` | LMDB environment directory for sequence-bucket feeds |
| `UPDATE_CACHE_MAP_SIZE` | `524288000` | Maximum LMDB cache size in bytes (500 MiB) |
| `MEDIA_URL` | `https://media.null.com` | Media server base URL |
| `MAX_MEDIA_SIZE` | `1073741824` | Largest upload a token may be issued for (bytes) |
| `HOURS_MEDIA_TYPES` | *(empty)* | Comma-separated media types that get 48 h tokens instead of 24 h |
| `UPLOAD_PRIVATE_KEY` | *(empty)* | Media signing seed: 64 hex chars, or base64/base64url of the raw 32 bytes |

---

## 7. Authentication and tokens

### 7.1 Sign-in (two steps)

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    participant R as Redis
    C->>S: POST /api/auth/server-entry with passport and user id
    S->>S: verify passport with Null Service key
    S->>R: SET challenge, 60 s, NX
    S-->>C: challenge_id, challenge, expires_in
    C->>S: POST /api/auth/server-challenge with signed challenge
    S->>R: GETDEL challenge, single use
    S->>S: verify Ed25519 signature with passport pub key
    S-->>C: access_token, refresh_token, expires
```

**Step 1 — `POST /api/auth/server-entry`**

```json
{ "passport_token": "<payload>.<sig>", "userId": "<sub in passport>", "invite_pin": "optional" }
```

Checks, in order: private-server pin present → passport signature and expiry (403 on failure)
→ `userId` equals the passport `sub` → per-IP/user limiter (10 per minute, 429). Returns:

```json
{ "challenge_id": "…", "challenge": "<base64url 32 bytes>", "expires_in": 60 }
```

**Step 2 — `POST /api/auth/server-challenge`**

```json
{ "challenge_id": "…", "answer": "<base64url Ed25519 signature over the raw challenge bytes>" }
```

The challenge is deleted on first read, so a wrong answer burns it. Returns:

```json
{ "access_token": "…", "refresh_token": "…", "expires": 3600 }
```

### 7.2 Token types

All are HS256 JWTs signed with `JWE_SECRET` and distinguished by a `type` claim. A token of one
type is rejected by every other type's dependency.

| `type` | Used for | Lifetime | Dependency |
|---|---|---|---|
| `access` | User API and user WebSocket | 60 min | `require_jwe_auth` |
| `refresh_token` | Obtaining a new session | 7 days (user), 3–30 days (annotator) | `verify_refresh_token` |
| `annotator` | Annotator routes | 10 days at login, 24 h on refresh | `require_annotator_auth` |
| `admin` | Admin routes | `JWE_EXP_MINUTES` (60) | `require_admin_auth` |

Claims: `sub`, `iat`, `exp`, `type`; access/refresh also carry `jti` (the session id); refresh
carries `rid` (this specific token's Redis row).

**Refresh rotation** with reuse detection is implemented in `app/utility/auth.py`
(`rotate_refresh_token`, `revoke_session`) and exposed through `POST /api/auth/refresh`: a refresh
token is consumed on use, and presenting an already-consumed one blocks the whole session.
`POST /api/auth/logout` accepts the refresh token in the JSON payload, deletes its refresh session,
and blocks the session JTI. Protected dependencies check the blocklist, so revoked access and
annotator tokens are rejected immediately.

### 7.3 Invitations

`SERVER_TYPE=private` requires `invite_pin` on server entry. The pin is an 8-character
alphanumeric string generated with nanoid (or chosen by the admin), stored **hashed**
(SHA-256) in the `invite_pins` table, and validated against the database — not merely
claimed ([gaps](#19-security-notes-and-known-gaps)).

| Kind | Behaviour |
|---|---|
| `permanent` | The standing pin. Creating a new one revokes the previous, so at most one is live ("until changed"). |
| `single_use` | One redemption (one new account), recording who used it and when. Optional TTL in seconds. |

Admins mint pins (see [Admin](#12-admin)). `server-entry` checks the pin **after** the rate
limiter, so guessing is capped by that budget too, and a wrong pin is reported as one generic
403 — the response never distinguishes "wrong", "already used", "expired" or "revoked" (the
reasons go to the log only). Single-use redemption is guarded inside one `UPDATE`
(`used_at IS NULL`), so two entrants racing the same pin can never both be admitted.

There is also a separate per-account invitation-token flow (`INVITATION_JWS_KEY`, single-use
JWS + Redis row) used where an invite must name the invited user's `user_id` in advance.

---

## 8. Messaging

### 8.1 The `Message` model (client → server)

| Field | Type | Notes |
|---|---|---|
| `recipient_ids` | `[{userId ≤36, userName? ≤50}]` | 1 to 1,000 recipients |
| `serverId` | string | Destination server. Equal to `SERVER_ID` ⇒ local delivery; otherwise forwarded to that peer |
| `messageId` | string ≤ 36 | Client-chosen; the recipient dedupes on it |
| `logicalId` | string ≤ 36 | Groups edits/versions of one logical message |
| `conversationId` | string ≤ 36 | |
| `messageType` | integer | See below |
| `message` | string ≤ 10,000 | Opaque to the server |
| `messageOrder` | integer? | Optional ordering hint |
| `nonce` | string ≤ 36 | |
| `senderSequence` | integer | Per-sender counter |

The server adds `sender_id` (from the token), `timestamp`, `protocolVersion` and `serverId`
to produce the `MessageEmit` that recipients receive.

**`messageType` values**

| Range | Meaning |
|---|---|
| 0–2 | `exchange`, `message`, `media` |
| 3–8 | `ping`, `pong`, `join`, `leave`, `metadata`, `error` |
| 9–11 | `keys`, `read`, `received` |
| 12–16 | `polls`, `poll_vote`, `poll_close`, `pin`, `unpin` |
| 17–19 | `edit`, `delete`, `thread_reply` |
| 20–23 | `link_preview`, `location`, `contact_card`, `sticker` |
| 24–27 | `typing_start`, `typing_stop`, `reaction_add`, `reaction_remove` |
| 28–32 | `room_rename`, `room_avatar_update`, `user_mute`, `user_kick`, `user_ban` |
| 33–35 | `call_start`, `call_end`, `webrtc_signal` |
| 36–37 | `annotation`, `updates` |

### 8.2 Sending

`POST /api/message` (or the same JSON over the WebSocket) returns:

```json
{ "messageId": "…", "timestamp": 1760000000, "forwarded": [], "forward_errors": {} }
```

Order of operations:

1. Build one `MessageEmit`.
2. **SQL:** write one `message_bodies` row and one `inbox` row per recipient, in one transaction. A recipient who already holds this `(recipient, messageId)` is skipped, so a retry is safe.
3. **Local destination:** `XADD` the payload to each recipient's Redis stream (live delivery).
4. **Remote destination:** sign an envelope and forward it to the peer ([Federation](#9-federation)). A forwarding failure is reported in `forward_errors` and does **not** fail the request.

> **Behaviour kept from the original design:** the local inbox rows are written even when the
> destination is another server. Those recipients live elsewhere and will never pull them here,
> so the rows simply expire after 7 days.

### 8.3 Receiving and acknowledging

| | |
|---|---|
| `GET /api/messages` | Everything unexpired in the caller's inbox, oldest arrival first. One query. |
| `POST /api/messages/ack` | Body: JSON array of up to 100 `messageId`s. Deletes the caller's inbox rows, then any body no inbox row references. Returns `{"deleted": n}`. Scoped by recipient: you can only ack your own. |

**Contract for clients:** acknowledge a message only *after* persisting it locally; deduplicate on
`messageId`. Delivery is at-least-once, and the same message can legitimately arrive twice around a
reconnect (the stream cursor is pinned *before* the backlog flush so nothing is missed).

### 8.4 User WebSocket — `/api/messages/ws`

**Connect** with `Authorization: Bearer <access_token>`, or `?token=<access_token>` where headers
cannot be set.

Admission, in order: per-window admission limit → token present → token valid → accept →
connection lease. The socket is never refused for being too many: when the global cap is
full the **longest-lived** sockets are dropped to make room, and a socket opened for a user
who is already connected **displaces** the older one. A dropped socket notices it lost its
lease within `PRESENCE_TTL_SECONDS / 2` and closes itself.

| Rejection | Where | What the client sees |
|---|---|---|
| Admission limit, missing token, invalid token | Before `accept` | Handshake refused (HTTP 403 at the ASGI layer); the reason is only in server logs |
| Global cap un-clearable (Redis drift only) | After `accept` | Close code **1013** |
| Displaced by a newer connection | After `accept` | Close code **1013** ("Connection replaced") |

**Frames from the client**

| Frame | Response |
|---|---|
| `{"type":"ping"}` | `{"type":"pong"}` |
| A `Message` document | `{"message_sent": {…send result…}}` or `{"error":"invalid message"}` |

**Frames from the server**

```json
{ "message": { "sender_id": "…", "messageId": "…", "…": "…" } }
```

On connect the server first flushes the SQL inbox backlog, then streams live from Redis.

**Presence.** One user holds one live socket. Presence is a Redis lease of
`PRESENCE_TTL_SECONDS` (20 s), refreshed by every frame in either direction. **Clients should send
a ping about every 10 s**: if the lease lapses while the socket is still open, the same user could
open a second socket.

`POST /api/presence` takes up to 100 user ids and returns `{"<id>": true|false}`.

---

## 9. Federation

Two servers exchange a **signed envelope**:

```json
{
  "senderId": "server_a",
  "message": { "…": "the MessageEmit" },
  "recipients": [{ "userId": "…", "userName": "…" }],
  "timestamp": 1760000000,
  "nonce": "<random hex, ≤ 64>",
  "signature": "<base64 Ed25519 signature>"
}
```

### 9.1 Signing

The signature covers `{senderId, message, recipients, timestamp, nonce}` serialised as canonical
JSON: `sort_keys=True`, separators `(",", ":")`, `ensure_ascii=False`, UTF-8. `recipients` is
**inside** the signed set on purpose, since `MessageEmit` carries no recipient list and a forwarder
could otherwise rewrite who a message is for. Peer public keys are base64 of the raw 32 bytes.

### 9.2 Verification (receiver)

All four must pass, in this order, otherwise HTTP 401 (or a closed socket):

1. `senderId` is in the local peer table. **The key comes from the directory cache, never from the request.**
2. `|now − timestamp| ≤ FEDERATION_CLOCK_SKEW_SECONDS`.
3. The nonce has not been seen (atomic `ZADD NX`, kept for `FEDERATION_NONCE_TTL_SECONDS`).
4. The Ed25519 signature verifies.

A verified envelope is delivered with `deliver_inbound`, which has **no forward branch**: an
inbound message is delivered once and stops, so messages cannot loop between servers.

### 9.3 Transports

| Transport | Endpoint | Notes |
|---|---|---|
| REST | `POST /api/federation/messages` | One envelope per request. Default. |
| WebSocket | `/api/federation/ws` | First frame must be a valid envelope within **10 s**; optional `x-federation-sender` header must match it. Later frames are each authenticated; a bad frame is dropped without closing the link. Closes after `S2S_WS_IDLE_SECONDS + 30` of silence. |

**Escalation.** Sending starts over REST. When sends to one peer exceed `S2S_REST_THRESHOLD` within
`S2S_REST_WINDOW_SECONDS`, the sender opens one WebSocket to that peer. A Redis claim ensures only
**one worker** opens a link per peer. There is no keepalive; the sweeper closes links idle for
`S2S_WS_IDLE_SECONDS`, after which traffic returns to REST and has to earn a socket again. If the
peer refuses WebSockets, sending falls back to REST and the counter resets so the failure is not
retried on every message.

### 9.4 The peer directory

- On boot and every `DIRECTORY_REFRESH_SECONDS`, the server `GET`s `DIRECTORY_URL` (accepts `{"servers":[…]}` or a bare list) and **merges** valid entries into the `peers` table.
- It is a **merge, never a replace**. A peer missing from one response keeps its row, so a directory outage cannot empty the routing table under in-flight messages. One malformed entry is skipped, not fatal.
- Concurrent refreshes from several workers are safe: a lost insert race rolls back and retries once.
- Lookups use a **60 s per-worker cache** (misses included, capped at 1,024 entries). A refresh clears its own worker's cache; other workers catch up within 60 s.
- `GET /api/federation/servers` publishes ids, URLs and public keys (never anything private), plus this server's own entry when `SERVER_PUBLIC_URL` is set. It is unauthenticated because the directory application must read it.

The directory is a **trust anchor**: whoever controls it controls which keys are accepted.

---

## 10. Updates, comments and annotation

Updates are **public and unencrypted**. A post is invisible in feeds until an annotator labels it.

```mermaid
sequenceDiagram
    participant U as User
    participant S as Server
    participant D as SQL
    participant R as Redis queue
    participant N as Annotator
    U->>S: POST /api/updates
    S->>D: insert row, annotated false
    S->>R: XADD update id
    N->>S: GET /api/updates/subscribe
    S-->>N: SSE event with the post
    N->>S: POST /api/annotation
    S->>D: set category, labels, annotated true
    N->>S: POST /api/updates/ack
    U->>S: GET /api/get_updates/category/politics/{seq_bucket}
    S-->>U: annotated posts, newest first
```

### 10.1 Posting — `POST /api/updates`

```json
{
  "nickname": "≤15 chars",
  "avatar": "optional, ≤5000 chars — avatar spec or URL for the poster",
  "text": "≤10,000 chars",
  "categories": ["<one of the Categories enum>", "…"],
  "hashtag": "optional, ≤300 chars, comma-separated",
  "media": true
}
```

`media` is only the flag; the media itself is uploaded through the separate media
endpoints. The author is taken from the token and stored server-side. The response
includes `update_id`, `annotated: false`, and `expires` — **the lifetime in
seconds**, not an absolute timestamp. If the annotator-queue write fails, the row
is deleted so no post is stranded.

### 10.2 The feed — GET `/api/get_updates/...`

`num` is the inclusive upper bound of a 100-sequence bucket: `/api/get_updates/200`
returns rows whose database sequence is 101–200. It must be 0 or a positive multiple of 100.
Use `0` to request the oldest available bucket. If the requested bucket has no matching posts,
the response falls back to the oldest bucket with matching posts.

| Route | Filter |
|---|---|
| `GET /api/get_updates/{num}` | All updates in the bucket |
| `GET /api/get_updates/category/{category}/{num}` | One category |
| `GET /api/get_updates/hashtags/{hashtags}/{num}` | One hashtag |
| `GET /api/get_updates/user/{user_id}/{num}` | One user ID (32–36 characters) |

These are separate paths so each filter remains one path parameter and is unambiguous to the
router and CDN. Results are newest first and each item has the same document structure as the
update feed, including `seq`, `user_id`, `categories`, `annotations`, and `safety`. Every route
returns an object with `updates` and `next_num`, for example:

```json
{"updates": [{"seq": 5501}], "next_num": 5600}
```

`next_num` is always rounded up to the inclusive 100-sequence bucket upper bound. For example,
if the oldest matching sequence is 5433, the fallback returns the 5401–5500 bucket and
`next_num: 5500`; if it is 5501, it returns the 5501–5600 bucket and `next_num: 5600`.
If there are no matching posts at all, `updates` is empty and `next_num` is 0.

The server checks `UPDATE_CACHE_DIR` first (default `data/update_cache`), an LMDB environment
directory. Cache entries are keyed by feed filter and requested bucket, and store the complete
response, including empty results and the actual bucket used by a fallback.
Updates refresh only matching cached filters in their sequence bucket. Cache entries are also
reloaded when their earliest update expires. Responses allow shared CDN caching for 120 seconds;
each full URL is a distinct CDN cache key.

`GET /api/get_update/{update_id}` returns one document in the same shape — used by
the client to resolve a reposted post that isn't in its local cache. Missing or expired posts are a
404.

### 10.3 Deleting — `POST /api/delete_update`

```json
{ "update_id": "…" }
```

A post can be removed before its expiry by **its author or an admin**. The author is fixed at post
time and compared against the token subject, so the author id is never exposed to callers.

| Outcome | Status |
|---|---|
| Post missing or expired | 404 |
| User token, caller is not the author | 403 |
| Deleted (author, or admin token) | 200 `{"update_id": "…", "deleted": true}` |

The route takes either an access token or an admin token. The row is deleted in one statement; its
categories, views and reports go with it through `ON DELETE CASCADE`, and its LMDB comment list is
removed as well. If the post was
still in the annotator queue, its stream entries are dropped so no annotator labels a post that no
longer exists. Deletion is rate-limited like posting (§14.2).

### 10.4 Comments

| Route | Behaviour |
|---|---|
| `POST /api/comment_to_post` | Appends a top-level comment to the update's LMDB comment list. Extends the post's expiry and notifies the post owner. |
| `POST /api/comment_to_comment` | Requires `reply_to` to identify a comment on the same update. Appends the reply to that update's LMDB list. |
| `GET /api/check_comments/{update_id}` | Reads comments from LMDB, oldest first. CDN cache lifetime: 120 seconds. |
| `POST /api/delete_comment` | Body: `{update_id, comment_id}`. Only the comment's author may delete it. |
| `GET /api/notifications` | Atomically returns and clears the authenticated user's Redis notification list. |

Body: `{ "update_id", "reply_to"?, "at_user"?, "nickname"?, "avatar"?, "media", "text" }`.
`media` is only the flag. `avatar`, when present, is the sender's avatar spec or URL
(≤5000 chars). `at_user`, when present, is the mentioned user's 32–36 character user
ID. It creates a notification for that user on both top-level comments and replies. Only top-level
comments notify the post owner. Responses include `comment_id`, `user_id`, `reply_to` and
`at_user`, so replies keep their parent.
Notifications are queued in Redis lists keyed by recipient user ID and remain there until fetched.
`GET /api/notifications` requires authentication and atomically reads and deletes the caller's
list, returning `{"notifications": [...]}`. Each item includes its `update_id`, `comment_id`,
sender `user_id` and `nickname`, plus whether the sender mentioned the recipient.
Comments are stored in LMDB, keyed by update ID; PostgreSQL is no longer the comment store. On
startup, any existing PostgreSQL comments are copied to LMDB and the legacy `comments` table is
dropped. Deleting an update (including expiration cleanup) also removes its LMDB comment list.

### 10.5 Progress and interaction

- `POST /api/check_update_progress?update_id=…` → `{views, likes, follows, dislikes}`. Missing or expired posts are a 404.
- `POST /api/mark_update_read` with `{update_id, like?, follow?, dislike?, unfollow?}`. A view counts **once per user per update** (the composite primary key on `update_views` is the guard); counters change with atomic `col = col + 1` updates. `unfollow` decrements `follows` by one, clamped at 0. Likes, follows, dislikes and unfollows are **not** deduplicated: every call moves its counter, so the caller tracks its own follow state.

### 10.6 Annotator routes

| Route | Purpose |
|---|---|
| `POST /api/annotator_login` | `{annotator_id, annotator_password}` → `{access_token, refresh_token}` |
| `POST /api/annotator_refresh` | Refresh-token bearer → new pair |
| `GET /api/updates/subscribe` | SSE stream (below) |
| `POST /api/updates/ack` | `{update_id}` → removes it from the queue |
| `POST /api/annotation` | Applies the labels |

**SSE event**

```text
id: <redis stream id>
event: update
data: {"update_id","user_id","nickname","media","text","category","hashtag"}

: keepalive          ← every 15 s when idle
```

Unacknowledged events are replayed from the pending list when the annotator reconnects.

**Annotation body** (`SentAnnotations`):

```json
{
  "update_id": "…",
  "user_id": "ignored — the author was fixed at post time",
  "category": "final category",
  "annotations": [{ "category": "…", "score": 0.0 }],
  "safety": {
    "schema_version": "1.0",
    "flags": [{ "name": "…", "intensity_percent": 0, "severity_percent": 0,
                "subcategories": [{ "name": "…", "intensity_percent": 0 }] }],
    "context": { "stance": "endorsed|quoted|condemned|educational|fictional|descriptive|unclear" }
  }
}
```

Annotation is one idempotent `UPDATE`: it is safe to repeat, **preserves the counters**, and
refreshes the expiry. It returns 404 if the update is missing or expired.

---

## 11. Media signed URLs

The server never handles file bytes. It issues **signed URLs** that a separate media server honours.

### 11.1 Format

```text
<MEDIA_URL>/<server_name>/<action>/<base64url(payload)>.<base64url(signature)>
```

`action` is `upload` or `download`. The signature (Ed25519) covers the **exact payload bytes in the
URL**, so the verifier never re-serialises JSON. The payload is **signed, not encrypted**: anyone
holding the URL can read it.

| Action | Payload fields |
|---|---|
| `upload` | `file_id` (new UUID), `media_type`, `size` (the cap), `action`, `name`, `expires` |
| `download` | `file_id`, `size`, `action`, `expires` (48 h) |

Tokens last 24 h, or 48 h for types listed in `HOURS_MEDIA_TYPES`. `size` must be positive and not
exceed `MAX_MEDIA_SIZE`.

### 11.2 What the media server must do

`app/utility/media_token.py` depends only on `cryptography`, so the media server can copy it as-is.

1. `decode_token(token, public_key, action=<from the URL path>)`. This checks signature, action and expiry, and raises `MediaTokenError` otherwise. A download token must never work on an upload path.
2. **Upload:** reject bodies larger than `payload["size"]`, and accept each `file_id` **once** (tokens are reusable until expiry).
3. **Download:** serve the file named by `file_id`, using the stored file's real size.

Register this server's public key with the media server:

```bash
python -c "from app.routes.media import _load_signing_key; from app.utility.media_token import public_key_b64u; print(public_key_b64u(_load_signing_key()))"
```

If `UPLOAD_PRIVATE_KEY` is missing or invalid, only the media routes return 500; the rest of the
server boots normally.

---

## 12. Admin

Admins can **view, moderate posts, and manage the gate for private servers**. The acting routes
are `POST /api/delete_update` (any post) and the invite-pin routes below. There is no kick or
content edit. Blocking is configured through the environment.

| Route | Auth | Purpose |
|---|---|---|
| `POST /api/admin/admin_login` | `ADMIN_USERNAME` / `ADMIN_PASSWORD` | Returns `{access_token, expires}`. Compared in constant time. Tokens are `type=admin`, valid for `JWE_EXP_MINUTES`, not refreshable. |
| `GET /api/admin/presence/count` | Admin token | `{"online": n}`, the number of live presence leases |
| `POST /api/admin/invite-pin` | Admin token | Mint an invite pin: `{kind: "permanent"\|"single_use", pin?, expires_in?}`. The plaintext pin is returned **here and nowhere else** — only its SHA-256 hash is stored. |
| `GET /api/admin/invite-pins` | Admin token | Pin metadata, newest first (never the pin itself) |
| `POST /api/admin/invite-pin-revoke` | Admin token | Kill a pin by `pin_id` (leaked or cancelled invite) |

Admin tokens are rejected by user routes, and user tokens are rejected by admin routes.

---

## 13. HTTP and WebSocket API reference

All paths are under `/api` unless noted. "Rule" is the key in `app/rules.py`.

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `GET` | `/` *(no prefix)* | none | Health |
| `POST` | `/auth/server-entry` | none | Passport → challenge |
| `POST` | `/auth/server-challenge` | none | Signed challenge → session |
| `POST` | `/auth/refresh` | refresh token | Rotate the refresh token and issue a new session |
| `POST` | `/auth/logout` | access token + JSON `refresh_token` | Delete the refresh session and revoke the session |
| `POST` | `/message` | user | Send a message |
| `GET` | `/messages` | user | Pull inbox |
| `POST` | `/messages/ack` | user | Acknowledge (≤ 100 ids) |
| `POST` | `/presence` | user | Online state for ≤ 100 users |
| `WS` | `/messages/ws` | user token | Live messaging |
| `POST` | `/updates` | user | Publish an update |
| `GET` | `/get_updates/{num}` | public | Sequence-bucket feed query with URL filters |
| `GET` | `/get_updates/category/{category}/{num}` | public | One category, sequence bucket |
| `GET` | `/get_updates/hashtags/{hashtags}/{num}` | public | One hashtag, sequence bucket |
| `GET` | `/get_updates/user/{user_id}/{num}` | public | One user's updates (ID 32–36 characters), sequence bucket |
| `POST` | `/get_update` | user | Single update by id |
| `POST` | `/delete_update` | user or admin | Delete an update (author, or admin for any post) |
| `POST` | `/comment_to_post` | user | Comment |
| `POST` | `/comment_to_comment` | user | Reply |
| `GET` | `/check_comments/{update_id}` | public | Read comments |
| `GET` | `/notifications` | user | Atomically read and clear notifications |
| `POST` | `/delete_comment` | user | Delete own comment |
| `POST` | `/check_update_progress?update_id=` | user | Read counters |
| `POST` | `/mark_update_read` | user | View / like / follow / dislike |
| `POST` | `/send-media`, `/receive_media` | user | Signed media URLs *(router must be mounted, see gaps)* |
| `POST` | `/annotator_login`, `/annotator_refresh` | credentials / refresh | Annotator session |
| `GET` | `/updates/subscribe` | annotator | SSE feed |
| `POST` | `/updates/ack`, `/annotation` | annotator | Queue ack, labels |
| `POST` | `/admin/admin_login` | admin credentials | Admin token |
| `GET` | `/admin/presence/count` | admin | Online count |
| `POST` | `/admin/invite-pin` | admin | Mint an invite pin (permanent or single-use) |
| `GET` | `/admin/invite-pins` | admin | Pin metadata list |
| `POST` | `/admin/invite-pin-revoke` | admin | Revoke a pin by id |
| `GET` | `/federation/servers` | none | Public peer list |
| `POST` | `/federation/messages` | signed envelope | Inbound federated message |
| `WS` | `/federation/ws` | signed first frame | Inbound federated frames |

Errors are JSON: `{"detail": …}`. Unhandled errors return `500 {"detail":"Internal server error","request_id":"…"}`.
Every response carries an `x-request-id` header (a supplied value is honoured only if it matches `[A-Za-z0-9_-]{1,64}`).

---

## 14. Request pipeline, limits and rate limiting

### 14.1 Hard limits

| Limit | Value | Result |
|---|---|---|
| Request body | 20,000 bytes | 413 |
| Body read time | 5 s | 408 |
| Content type (requests with a body) | `application/json` or `+json` | 415 |
| Recipients per message | 1,000 | 422 |
| Message / update / comment text | 10,000 chars (comments: body limit) | 422 |
| Ack body | 100 ids | 422 |
| Presence query | 100 ids | 422 |
| Live stream per user | ≈ 1,000 entries | trimmed |
| User WebSocket | 1 per user, `WEBSOCKET_MAX_CONNECTIONS` total; new sockets displace the oldest | 1013 |

The global 20,000-byte cap applies to **every** HTTP body, including media routes.

### 14.2 Staged rate limits

Rules in `app/rules.py` use `count-minutes_count-minutes_…`. Tiers **escalate**: when the current
window's count is used up the limiter moves to the next tier, and only denies once the last tier is
exhausted. `5-1_10-5_20-15` means 5 per minute, then 10 per 5 minutes, then 20 per 15 minutes, then
denied. Denial returns `429 {"detail":"Too many requests"}` after a deliberate delay of
`min((stage+1)·1.5, 6)` seconds. Counters are atomic (a Redis Lua script) and shared by all workers.

Key rules: `/api/message` `60-1_300-5_1000-30` · `/api/messages` `60-1_200-5_500-30` ·
`/api/updates` `10-1_30-5_60-15` · `/api/get_updates/...` `30-1_100-5` · `/api/get_update`
`30-1_100-5` · admin and annotator login
`5-1_10-5_20-15` · `/api/federation/messages` `600-1_3000-5_10000-30`.

> **Important — how limits are keyed today.** The limiter runs *before* authentication, so it cannot
> see the user. Every limit is currently keyed by **IP + a hash of the User-Agent**, not by user,
> and all users behind one NAT share one budget. See [known gaps](#19-security-notes-and-known-gaps).

Other limiters: sign-in entry (10/min per IP+user, in-route), OTP/SMS (3 per phone per 10 min and
5 per IP per hour, sliding window), WebSocket admission (per window, per family).

---

## 15. Lifecycle and background tasks

**Startup**

1. Connect Redis (fails fast if unreachable).
2. `check_db()`: fails fast if the database is unreachable or unmigrated.
3. Start the DB sweeper.
4. Fetch the peer directory once, then start the refresh loop.
5. Start the peer-socket idle sweeper.

**Shutdown:** stop peer sockets and loops → stop the DB sweeper → dispose the DB engine → close Redis.

| Task | Interval | Does |
|---|---|---|
| DB sweeper | 60 s | Deletes expired `updates` and `message_bodies` (children cascade) |
| Directory refresh | `DIRECTORY_REFRESH_SECONDS` (≥ 60) | Merges peers from the directory |
| Peer-socket sweeper | `S2S_WS_IDLE_SWEEP_SECONDS` (15) | Closes idle outbound sockets |

Each worker process runs its own copy of each task; all are safe to run concurrently.

---

## 16. Logging

One logger (`worker_logger`) writes to stdout. A formatter redacts secrets from every record and
exception traceback: bearer tokens, JWT-shaped strings and URL-embedded passwords. Redaction of
exception detail and validation errors also runs by key name (`password`, `token`, `otp`,
`passport`, `phone`, `email`, `answer`, `invite_pin`, `secret`, …).

Request logs record **metadata only**: request id, method, path, status, duration. Bodies are never
read for logging. Keep it that way, and never log message text, tokens or keys.

---

## 17. Deployment

### Process

```bash
uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 2
```

Multiple workers are supported: presence acquisition is one atomic Lua script, the rate limiter and
nonces are shared in Redis, and only one worker escalates to a given peer. The peer cache is
per-worker (60 s staleness).

### Database

| | SQLite | PostgreSQL |
|---|---|---|
| Use for | Local development, a single small instance | Production, multiple workers |
| URL | `sqlite+aiosqlite:///./null.db` | `postgresql+asyncpg://user:pass@host:5432/null` |
| Notes | WAL mode, `busy_timeout=5000`, foreign keys forced on. Writes are serialised, so it will not scale across busy workers. Back up with `sqlite3 null.db ".backup out.db"`. | A `postgres://…` URL from a host must be rewritten to `postgresql+asyncpg://…`. Back up with `pg_dump`. |

Run `alembic upgrade head` as a **deploy step before** starting the new version.

### Redis

- Enable persistence (AOF) and set a password; do not expose it publicly.
- **Do not use an `allkeys-*` eviction policy.** It can evict presence, stream and session keys. Prefer `noeviction` with memory monitoring.
- Redis is not your backup; SQL is the durable store.

### Reverse proxy

- Terminate TLS. Forward the WebSocket `Upgrade`/`Connection` headers.
- Allow long-lived responses: raise read timeouts for SSE and WebSockets, and disable response buffering for `text/event-stream` (the app already sends `X-Accel-Buffering: no`).
- **Overwrite `X-Forwarded-For`** at the proxy. The app trusts its first value for rate limiting.

### Production checklist

- [ ] All secrets generated fresh; `.env` not in version control
- [ ] `SERVER_ID` unique; `SERVER_PUBLIC_URL` set if federating
- [ ] `DATABASE_URL` points at PostgreSQL and migrations are applied
- [ ] CORS origins restricted ([gaps](#19-security-notes-and-known-gaps))
- [ ] `/docs` and `/redoc` disabled or protected
- [ ] Redis password, persistence and eviction policy set
- [ ] Proxy timeouts, buffering and `X-Forwarded-For` handled
- [ ] Private-server invite validation implemented, if using `SERVER_TYPE=private`
- [ ] Tests run against PostgreSQL

---

## 18. Development and testing

```bash
uvicorn app.main:app --reload      # reload restarts background tasks; development only
pip install pytest
pytest tests/ -q
```

Currently automated: `tests/test_media_token.py` (round trip, tampering, wrong action, expiry, wrong
key, garbage input).

**Highest-value tests to add**

| Area | Cases |
|---|---|
| Inbox | Two recipients share one body; ack by one keeps it, ack by both removes it; duplicate `messageId` adds no rows; one user cannot ack another's |
| Updates | Newest-first order; annotate twice keeps counters; one view per user; comment extends expiry; reply to a comment on another post is rejected |
| Cleanup | Expired updates remove SQL views by cascade and their LMDB comment lists; expired bodies remove inbox rows |
| Peers | Merge never deletes; concurrent refresh survives an insert race; cache clears on refresh |
| Federation | Stale timestamp, replayed nonce, bad signature, unknown sender all rejected |
| Auth | Challenge works once; wrong token types rejected by each dependency |

Run the whole suite against **both** SQLite and PostgreSQL by changing only `DATABASE_URL`
(a CI service container works well; nothing needs installing locally).

**Changing a route — checklist**

1. Which auth dependency guards it, and is the token type right?
2. Is there a matching rule in `app/rules.py` with the **exact** path?
3. Do the Pydantic models bound every string, list and number?
4. Does every read filter `expires_at > now`?
5. Does a store function stay inside the portability rules (§4.4)?
6. If it is message-related, do both REST and WebSocket paths still behave the same?

`scripts/` holds the bot/load harness (`auto_bot.py`) and key generators; see `scripts/README.md`.
Bot output files can contain tokens, keys and message content. Treat them as secrets.

---

## 19. Security notes and known gaps

These are properties of the code today, listed so they are fixed deliberately rather than discovered.

| # | Gap | Impact | Direction |
|---|---|---|---|
| 1 | **Rate limiter runs before auth**, so limits are keyed by IP+UA, never by user | Users behind one NAT share a budget; a single user rotating UAs/IPs gets more | Apply user-keyed limits as a route dependency, or decode the token in the middleware |
| 2 | **`X-Forwarded-For` is trusted** unconditionally | Any client can spoof its IP and dodge IP limits | Trust it only from known proxies |
| 3 | **`rules.py` keys do not match the real auth routes.** Rules exist for `/api/server-entry`, `/api/auth/challenge`, `/api/auth/verify`; the routes are `/api/auth/server-entry` and `/api/auth/server-challenge`. Many other rules (sign-in, create-user, account, connections, …) name routes that are not mounted | The two sign-in routes get no middleware limit (server-entry still has its in-route limiter) | Correct the keys; delete stale rules |
| 4 | ~~**Private-server mode is not enforced.**~~ **Fixed.** `SERVER_TYPE=private` now validates `invite_pin` against the hashed pins in `invite_pins` (permanent or single-use, see §7.3). The original TODO's server-capacity check remains unimplemented | — | Track capacity elsewhere if needed |
| 5 | **CORS** allows every origin, with credentials | Over-broad for a browser-facing API | Restrict `allow_origins` |
| 6 | **`receive_media` has no ownership check** and signs the client-supplied `size` | Any signed-in user holding a `file_id` can get a download URL | Track media in a table (owner, allowed recipients) |
| 7 | **Likes, follows, dislikes are not deduplicated** | Counters can be inflated by repeating the call | Add a per-user interaction table |
| 8 | **Annotator credentials use plain `!=`** (not constant-time) | Minor timing side channel | Use `hmac.compare_digest` |
| 9 | **Unannotated posts are lost from the queue if Redis loses it** | They never appear in feeds | A periodic re-queue of unannotated rows |
| 10 | **Media router is not mounted** in `routers.py` | `/api/send-media` and `/api/receive_media` do not exist | `api_router.include_router(media_router)` |
| 11 | **Legacy modules remain** (`routes/servers.py`, `models/server.py`, `models/user.py`, stale rules) from features no longer in this service | Dead code and confusion | Remove, and drop the `servers` import from `routers.py` |
| 12 | **`/updates/ack` scans the whole queue** (`XRANGE`) | O(queue length) per ack | Track the stream id per update |
| 14 | **The health route checks nothing** | A broken Redis/DB still reports healthy | Add a readiness route |

**Secrets hygiene.** Real secrets in a shared or committed `.env` must be rotated. Keep private
keys out of source control and out of logs. Prefer environment variables or a secret manager in
production.

---

## 20. Troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| Startup fails with a Redis error | Redis unreachable. Check `REDIS_URL`. |
| Startup fails with `no such table` / relation does not exist | Migrations not applied. `alembic upgrade head`. |
| `database is locked` (SQLite) | Heavy concurrent writes. Move to PostgreSQL, or use one worker. |
| Token routes return 500 "JWS secret is not configured" | `JWE_SECRET` is empty. |
| Sign-in returns 403 "Invalid passport" | Wrong or missing `NULL_SERVICE_PUBLIC_KEY`, expired passport, or `userId` ≠ passport `sub`. |
| Sign-in returns 401 "Invalid or expired challenge" | Challenge older than 60 s, or already used. Start again at step 1. |
| Admin login always 401 | `ADMIN_USERNAME`/`ADMIN_PASSWORD` unset in the environment. |
| WebSocket handshake refused (403) | Admission limit, or missing/invalid/wrong-type token. Use an **access** token. |
| WebSocket closes with 1009 | No longer used for the message socket: an existing socket is now displaced instead of the new one refused. |
| WebSocket closes with 1013 | This socket was displaced by a newer connection (dropped to make room at `WEBSOCKET_MAX_CONNECTIONS`), or the cap could not be cleared. Reconnect; raise the cap only if displacement churn is too high. |
| `GET /api/messages` is empty | Already acknowledged, expired (7 days), wrong token subject, or sender targeted another `serverId`/user. |
| Federated messages never arrive | Check the sender's peer row, `serverUrl`, public-key encoding, clock skew, a reused nonce, and that the sender signs with the key the directory publishes. |
| Peer lookups fail right after adding a peer | Up to 60 s per-worker cache; wait, or restart. |
| SSE disconnects | Proxy read timeout or response buffering. |
| Media routes 500 "signing key is not configured/invalid" | `UPLOAD_PRIVATE_KEY` missing, or not 64 hex / base64 of 32 bytes. |
| Media routes 404 | The media router is not mounted ([gap 11](#19-security-notes-and-known-gaps)). |
| Feed is empty | Posts are invisible until annotated. Is the annotator connected and acknowledging? |
| A client sees the same post/message twice | Expected. Dedupe on `messageId` / `update_id`. |

---

*No license is declared in this repository. Add one before distributing the project.*