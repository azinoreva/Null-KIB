# Null KIB Backend

Null KIB is an asynchronous Python backend for a federated messaging and social-update service. It exposes a FastAPI application, stores live state in Redis, supports browser/mobile clients over HTTP and WebSockets, and exchanges signed messages with other KIB servers over HTTP or server-to-server WebSockets.

This document describes the implementation that is currently in this repository. It is intentionally operational: it explains how the process starts, where data goes, how authentication works, how a message travels through the system, and which routes are available.

## Contents

- [What the service does](#what-the-service-does)
- [Architecture](#architecture)
- [Repository layout](#repository-layout)
- [Requirements](#requirements)
- [Local setup](#local-setup)
- [Configuration](#configuration)
- [Starting the service](#starting-the-service)
- [Authentication](#authentication)
- [Messaging](#messaging)
- [Federation](#federation)
- [Updates and annotation](#updates-and-annotation)
- [Media and server directory](#media-and-server-directory)
- [HTTP API reference](#http-api-reference)
- [WebSocket reference](#websocket-reference)
- [Redis data model](#redis-data-model)
- [Security model](#security-model)
- [Rate limiting and request limits](#rate-limiting-and-request-limits)
- [Background tasks and shutdown](#background-tasks-and-shutdown)
- [Scripts and bot harness](#scripts-and-bot-harness)
- [Development workflow](#development-workflow)
- [Troubleshooting](#troubleshooting)
- [Known implementation boundaries](#known-implementation-boundaries)

## What the service does

The backend currently provides these broad capabilities:

1. User session authentication using a signed access token and rotating refresh tokens.
2. Message submission to one or more users, with optional delivery to another KIB server.
3. Redis-backed message buffering for recipients that are offline or have not acknowledged a message.
4. A bidirectional user WebSocket for live message delivery and outbound message submission.
5. Presence leases for users and limits on concurrent WebSocket connections.
6. Signed server-to-server federation with Ed25519 envelopes, timestamp validation, and nonce replay protection.
7. Public updates submitted by users and delivered to annotators through Server-Sent Events.
8. Annotation, comments, reactions/progress tracking, server registration, media configuration, and administrative routes.
9. Development and load-test automation through `scripts/auto_bot.py`.

The application does not use a traditional relational database in the visible request paths. Redis is the primary runtime store. Files under `data/` are mainly local bot output, cryptographic state, and development artifacts.

## Architecture

At startup, `app.main:create_app()` creates the FastAPI application and installs middleware in this order:

- CORS middleware, currently allowing all origins, headers, and methods.
- Redis-backed rate-limit middleware.
- JSON content-type enforcement for requests with bodies.
- A request-body timeout and 20,000-byte body-size limit.

The root router is mounted at `/api` in `app/routers.py`. Route modules use empty prefixes except for authentication, federation, and a few specialized groups. Therefore a route declared as `@router.get("/messages")` is available as `GET /api/messages`.

At application startup the service:

1. Connects to Redis using `REDIS_URL`.
2. Stores the shared Redis client on `app.state.redis`.
3. Performs an initial federation-directory refresh.
4. Starts the periodic federation-directory refresh task.
5. Starts the server-to-server socket sweeper.

At shutdown it cancels background tasks and closes the Redis client and connection pool.

### Main runtime flows

#### User message flow

```text
client
	-> POST /api/message or WebSocket /api/messages/ws
	-> validate Message with Pydantic
	-> create MessageEmit with sender/server metadata
	-> store recipient copy in Redis
	-> append local delivery to a Redis stream
	-> optionally forward a signed envelope to the destination server
	-> recipient pulls GET /api/messages, or receives it over WebSocket
	-> recipient POSTs /api/messages/ack with one or more message IDs
```

#### Federated message flow

```text
origin server
	-> resolve destination in cached peer directory
	-> sign FederationEnvelope with Ed25519
	-> POST /api/federation/messages or use /api/federation/ws
	-> destination verifies peer, timestamp, nonce, and signature
	-> destination stores the message for each local recipient
```

#### Annotator update flow

```text
user POST /api/updates
	-> update body stored with a TTL
	-> update ID appended to annotator Redis stream
	-> annotator GET /api/updates/subscribe
	-> annotator POST /api/updates/ack after consuming the event
	-> annotator POST /api/annotation
	-> indexed update becomes available to feed/comment/progress routes
```

## Repository layout

```text
app/
	main.py                    FastAPI factory, middleware, startup/shutdown
	routers.py                 Root /api router composition
	rules.py                   Rate-limit rules
	log.py                     Application logger
	models/                    Pydantic request, response, and wire models
	routes/
		authorisations.py        Passport challenge and session issuance
		admin.py                 Admin login and presence count
		annotator.py             Annotator login and refresh
		federation.py            Signed server-to-server HTTP/WebSocket ingress
		media.py                 Media handoff routes
		message.py               User messaging, buffering, and presence
		servers.py               Server directory and server registration
		updates.py               Posts, annotation, comments, and progress
		websocket.py             User-facing message WebSocket
	utility/
		_redis.py                Redis client lifecycle and helpers
		auth.py                  Token creation and verification
		config.py                Environment-backed settings
		federation_crypto.py     Ed25519 signing, verification, replay defense
		limiter.py               Redis Lua rate limiting
		peers.py                 Federation directory cache and peer sockets
		...                      Notifications, Firebase, Google, media helpers

scripts/
	auto_bot.py                Async demo/load-test bot
	create_federation_keys.py  Generate federation Ed25519 keys
	create_root_user.py       Generate root-user bootstrap material
	create_server_keys.py      Generate server authentication keys
	kib_crypto.py              Client-side DH and ratchet utilities for the bot
	README.md                  Script-specific documentation

data/                        Local bot state and development output
test/check.py                Manual WebSocket connectivity check
```

## Requirements

- Windows, Linux, or macOS.
- Python 3.10 or newer is recommended because the code uses modern type syntax.
- Redis available at the configured `REDIS_URL`.
- A virtual environment for Python dependencies.
- Ed25519 server keys for authenticated user sessions.
- Ed25519 federation keys when this instance participates in federation.

The pinned packages are listed in [requirements.txt](requirements.txt). The most important runtime dependencies are FastAPI, Uvicorn, Pydantic 2, Redis asyncio, PyJWT, `jwcrypto`, `cryptography`, `httpx`, and `websockets`.

## Local setup

### 1. Create and activate a virtual environment

PowerShell:

```powershell
python -m venv venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
.\venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Bash:

```bash
python3 -m venv venv
source venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 2. Start Redis

The default connection is `redis://localhost:6379`. Run Redis locally, or set `REDIS_URL` to a reachable Redis instance before starting the application.

Verify connectivity with a Redis client appropriate to your installation. The application itself calls `PING` during startup and fails fast if Redis cannot be reached.

### 3. Generate local server keys

From the repository root:

```bash
python scripts/create_server_keys.py
python scripts/create_federation_keys.py
```

The authentication helper looks for `server_private_key.pem` and `server_public_key.pem` beside the repository when the corresponding environment variables are absent. Federation crypto similarly falls back to `federation_private_key.pem` and `federation_public_key.pem`.

Keep private key files out of source control and out of logs. Production deployments should prefer base64-encoded environment variables or a secret manager.

User passports are verified with the Null Service public key, configured through
`NULL_SERVICE_PUBLIC_KEY` or the local `null_service_public_key.pem` file. The
server private key is not used for passport verification.

### 4. Create local environment settings

Create a `.env` file in the repository root. A minimal development configuration is:

```dotenv
REDIS_URL=redis://localhost:6379
JWE_SECRET=replace-with-a-long-random-secret
PASSWORD_SALT=replace-with-a-long-random-salt
SERVER_ID=server_2
SERVER_TYPE=public
JWE_EXP_MINUTES=60
```

Add the server and federation key variables when keys are not stored beside the repository. Do not copy real credentials, private keys, OTPs, or production secrets into this README.

## Configuration

`app/utility/config.py` loads `.env` and constructs an immutable `Settings` object at import time. Values are therefore read when the process starts; restart the process after changing configuration.

### Authentication and identity

| Variable | Default | Purpose |
| --- | --- | --- |
| `JWE_SECRET` | empty | HMAC secret used by the current JWT/JWS-style session tokens |
| `JWE_ISSUER` | `Null-Backend` | Issuer setting retained for session configuration |
| `JWE_EXP_MINUTES` | `60` | Access-token lifetime |
| `PASSWORD_SALT` | empty | Fixed salt used by server-side hashing helpers |
| `INVITATION_JWS_KEY` | empty | Invitation validation material |
| `ROOT_PASSWORD` | empty | Root bootstrap script input |
| `SERVER_PRIVATE_KEY` | empty | Base64-encoded server Ed25519 private PEM |
| `SERVER_PUBLIC_KEY` | empty | Base64-encoded server Ed25519 public PEM |
| `NULL_SERVICE_PUBLIC_KEY` | empty | Base64-encoded Null Service Ed25519 public PEM used to verify user passports |
| `SERVER_ID` | `server_2` | Local server identity |
| `SERVER_NAME` | `Null-Official` | Local display name |
| `SERVER_TYPE` | `public` | `public` or `private` entry behavior |

### Federation

| Variable | Default | Purpose |
| --- | --- | --- |
| `FEDERATION_PRIVATE_KEY` | empty | Base64-encoded federation Ed25519 private PEM |
| `FEDERATION_PUBLIC_KEY` | empty | Base64-encoded federation Ed25519 public PEM |
| `DIRECTORY_URL` | empty | Canonical directory endpoint to refresh |
| `SERVER_PUBLIC_URL` | empty | Public base URL advertised for this server |
| `DIRECTORY_REFRESH_SECONDS` | `86400` | Directory refresh interval, clamped to at least 60 seconds |
| `DIRECTORY_TIMEOUT_SECONDS` | `10` | Directory HTTP timeout |
| `S2S_REST_THRESHOLD` | `5` | Sends in the window before REST-to-WebSocket escalation |
| `S2S_REST_WINDOW_SECONDS` | `60` | Federation REST accounting window |
| `S2S_WS_IDLE_SECONDS` | `300` | Idle time before a peer socket is closed |
| `S2S_WS_IDLE_SWEEP_SECONDS` | `15` | Peer socket sweeper interval |
| `S2S_WS_ENABLED` | `1` | Enable server-to-server WebSocket escalation |
| `S2S_WS_CONNECT_TIMEOUT` | `5` | Peer WebSocket connection timeout |
| `FEDERATION_CLOCK_SKEW_SECONDS` | `60` | Accepted envelope timestamp skew |
| `FEDERATION_NONCE_TTL_SECONDS` | `300` | Replay nonce retention period |

### Media and miscellaneous settings

| Variable | Default | Purpose |
| --- | --- | --- |
| `MEDIA_URL` | `https://media.null.com` | Media service base URL |
| `MAX_MEDIA_SIZE` | `1073741824` | Maximum configured media size in bytes |
| `UPLOAD_PRIVATE_KEY` | empty | Upload signing material |
| `HOURS_MEDIA_TYPES` | empty | Comma-separated media types with time limits |
| `ANOTATOR_ID` | empty | Annotator account identifier |
| `ANOTATOR_PASSWORD` | empty | Annotator bootstrap credential |
| `PRESENCE_TTL_SECONDS` | `20` | User presence lease duration |
| `PROTOCOL_VERSION` | `1` | Message wire protocol version |
| `UPDATE_EXPIRATION` | 7 days | Update body TTL |

## Starting the service

Development mode with auto-reload:

```bash
uvicorn app.main:app --reload
```

Explicit host and port:

```bash
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Useful built-in endpoints:

```text
GET /                 health response
GET /docs             Swagger UI
GET /redoc            ReDoc
```

The health response is intentionally small:

```json
{"message":"Null-Backend running","status":"healthy"}
```

The health route confirms that the ASGI application is serving. It does not independently prove that every background task or downstream provider is healthy.

## Authentication

### User access tokens

Most user routes require:

```http
Authorization: Bearer <access_token>
```

`require_jwe_auth` validates the token, requires token type `access`, and exposes the authenticated subject as `user["sub"]`. The subject is also placed on `request.state.user_id`, allowing rate limits to be keyed by authenticated user rather than only by IP.

### Challenge-based sign-in

The user entry flow is two-step:

1. `POST /api/auth/server-entry` submits a signed passport and returns a short-lived challenge.
2. `POST /api/auth/server-challenge` submits a signature over that challenge and returns an access/refresh pair.

Challenges are stored in Redis for 60 seconds and are consumed with `GETDEL`, so a challenge is single-use. The current implementation verifies Ed25519 signatures from the passport and answer.

### Refresh and revocation

Refresh-token rotation and reuse detection are implemented in `app/utility/auth.py`. Treat refresh tokens as credentials. Store them securely on the client, never place them in URLs, and never log them.

### Annotator and admin credentials

Annotator tokens use a distinct token type and are checked by `require_annotator_auth`. They cannot be used as ordinary user access tokens. Admin routes have their own login and authorization code in `app/routes/admin.py`.

## Messaging

### Message models

`Message` is the client-to-server input model. It includes:

- `recipient_ids`: up to 1,000 recipients.
- `serverId`: destination server identity.
- `messageId` and `logicalId`.
- `conversationId`.
- `messageType`.
- message body and optional ordering information.
- a nonce and sender sequence.

`MessageEmit` is the server-emitted form. It adds sender, timestamp, protocol-version, and server metadata. `MessageType` is an integer enum covering normal messages, media, key exchange, read/received signals, reactions, moderation events, calls, and update/annotation messages.

### Sending

`POST /api/message` accepts a `Message` and returns a delivery summary. The server builds one `MessageEmit`, stores a copy for every recipient, and appends a local Redis Stream entry when the target server is the current server. If the target is remote, it signs and forwards a `FederationEnvelope`.

The WebSocket route accepts the same `Message` shape in a client frame and calls the same `deliver_message` function. REST and WebSocket sends therefore share storage and forwarding behavior.

### Receiving and acknowledgment

`GET /api/messages` returns all message payloads indexed for the authenticated user. The server stores each payload under a user-scoped key and records its ID in a user-scoped Redis set.

`POST /api/messages/ack` accepts a JSON array of message IDs:

```http
POST /api/messages/ack
Authorization: Bearer <access_token>
Content-Type: application/json

["message-id-1", "message-id-2"]
```

The handler deletes the corresponding message keys and removes the IDs from the user index. Acknowledgment is therefore the operation that drains the pull buffer.

There is currently no dynamic single-message delete route such as `DELETE /api/messages/{message_id}`. A client that needs to remove one buffered message must currently call the batch acknowledgment route with a one-element list.

### Important stream behavior

Message delivery uses two Redis structures:

1. A per-user indexed payload store used by `GET /api/messages` and the WebSocket backlog flush.
2. A per-user Redis Stream used for live WebSocket delivery.

Acknowledgment deletes the indexed payload copy. It does not delete historical Redis Stream entries. The user WebSocket reads the stream using a cursor and queues payloads for the socket writer. Clients should acknowledge a message only after they have durably accepted it locally. The same message may be observed more than once around reconnect boundaries; clients should deduplicate by `messageId`.

Message payloads expire after seven days, and streams are capped at approximately 1,000 entries using Redis Stream `MAXLEN` trimming.

## Federation

Federation is server-to-server communication, separate from user authentication. A federated envelope contains:

- the sending `serverId`;
- a `MessageEmit`;
- the recipients;
- a timestamp;
- a random nonce;
- an Ed25519 signature over all fields except the signature itself.

The receiving server resolves the sender in its cached directory. It does not trust a public key supplied by the request. It then checks timestamp freshness, records the nonce atomically in Redis, verifies the signature, and delivers the message to local recipients.

### Peer directory

`app/utility/peers.py` refreshes a directory response and merges valid entries into the Redis hash `s2s:peers`. A directory outage does not erase an existing cache. Entries contain a server ID, an absolute HTTP(S) URL, and a base64 public key.

### REST-to-WebSocket escalation

Normal forwarding starts over HTTP. The peer manager counts recent sends and can claim one outbound socket per peer when traffic crosses the configured threshold. Redis claims prevent multiple Uvicorn workers from opening competing sockets to the same peer. An idle peer socket is closed after `S2S_WS_IDLE_SECONDS`.

### Federation trust boundary

Federation private keys and user-session signing keys are separate. A federation key authenticates server envelopes; it must not be reused as the user-token secret. Directory data is public by design, but the private half of every Ed25519 pair must remain secret.

## Updates and annotation

Updates are non-encrypted public post bodies in the current model. `POST /api/updates` stores the update with a TTL and appends its ID to the annotator stream.

Annotators connect to `GET /api/updates/subscribe` using an annotator token. The endpoint is an SSE stream. It sends keepalive comments when idle and includes the Redis stream ID as the SSE event ID.

`POST /api/updates/ack` locates the stream entry by `update_id`, acknowledges it for the annotator consumer group, and removes it from the stream. This is separate from deleting the update body: annotation can still read the body from its update key after the stream event has been acknowledged.

`POST /api/annotation` reads the update, adds category and safety annotations, re-saves it with a fresh TTL, and indexes it into global, category, hashtag, and author sets/lists. Feed and interaction routes then use those indexes.

## Media and server directory

The server directory has two related concepts:

- User-facing server records in `app/routes/servers.py`, returned through `GET /api/servers`.
- Federation peer records in `app/routes/federation.py`, returned through `GET /api/federation/servers`.

The federation directory intentionally exposes only addressing and public-key information. It is not the same Pydantic model as the user-facing server record.

Server registration is an OTP flow:

1. `POST /api/register-server-pre` validates the submitted owner information and creates a five-minute OTP.
2. `POST /api/register-server-post` verifies the OTP, hashes sensitive identifiers, allocates a server ID, and saves the record.

The current development OTP sender prints the OTP to stdout. Replace this provider before treating the registration path as production-ready.

## HTTP API reference

All paths below are relative to the service origin. Except where noted, `/api` is required and a user Bearer token is expected.

### Authentication

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| `POST` | `/api/auth/server-entry` | No | Verify passport and issue challenge |
| `POST` | `/api/auth/server-challenge` | No | Verify challenge answer and issue session tokens |

### Messaging and presence

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| `POST` | `/api/message` | User | Send one message document |
| `POST` | `/api/presence` | User | Check online state for a list of user IDs |
| `GET` | `/api/messages` | User | Pull buffered message payloads |
| `POST` | `/api/messages/ack` | User | Delete buffered messages by ID list |
| `WS` | `/api/messages/ws` | User token | Bidirectional live messaging |

### Updates and annotation

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| `POST` | `/api/updates` | User | Publish an update |
| `GET` | `/api/updates/subscribe` | Annotator | Consume update SSE events |
| `POST` | `/api/updates/ack` | Annotator | Acknowledge an annotator stream item |
| `POST` | `/api/annotation` | Annotator | Save annotations for an update |
| `POST` | `/api/get_updates` | User | Query the update feed |
| `POST` | `/api/comment_to_post` | User | Add a top-level comment |
| `POST` | `/api/comment_to_comment` | User | Reply to a comment |
| `POST` | `/api/check_comments` | User | Read comments |
| `POST` | `/api/check_update_progress` | User | Read views/likes/follows/dislikes |
| `POST` | `/api/mark_update_read` | User | Record update interaction state |

### Servers and media

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| `GET` | `/api/servers` | User | List user-visible server records |
| `POST` | `/api/register-server-pre` | IP/registration checks | Request registration OTP |
| `POST` | `/api/register-server-post` | OTP | Complete server registration |
| `POST` | `/api/servers/{server_id}/media-url/otp` | Server owner | Request media URL change OTP |
| `POST` | `/api/servers/{server_id}/media-url` | Server owner/OTP | Change media URL |
| `POST` | `/api/send-media` | User | Send media metadata/handoff |
| `POST` | `/api/receive_media` | User | Receive media metadata/handoff |

### Administration and annotator sessions

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| `POST` | `/api/admin_login` | Admin credentials | Issue admin session |
| `GET` | `/api/presence/count` | Admin | Count active user presence leases |
| `POST` | `/api/annotator_login` | Annotator credentials | Issue annotator token |
| `POST` | `/api/annotator_refresh` | Annotator refresh | Refresh annotator session |

### Federation

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| `GET` | `/api/federation/servers` | Public | Return cached federation peers |
| `POST` | `/api/federation/messages` | Signed envelope | Receive one federated delivery |
| `WS` | `/api/federation/ws` | Signed first frame | Receive authenticated federated frames |

## WebSocket reference

### User socket

Connect to `/api/messages/ws` with either:

```text
Authorization: Bearer <access_token>
```

or, where a client cannot set headers:

```text
/api/messages/ws?token=<access_token>
```

The socket is bidirectional. A client can send:

```json
{"type":"ping"}
```

and receives:

```json
{"type":"pong"}
```

It can also send a normal `Message` document. The server responds with a `message_sent` result. Inbound messages are sent as:

```json
{"message": {"sender_id":"...", "messageId":"..."}}
```

The server permits one live user socket per user. A second connection is rejected, and global admission limits protect the process from connection floods. The socket refreshes the user's presence lease as traffic arrives.

### Federation socket

The federation socket is not authenticated with a user JWT. The first text frame must be a valid signed `FederationEnvelope`. A peer may also send `x-federation-sender`; if present, it must match the envelope sender. Later frames are independently authenticated. Bad frames are logged and dropped without necessarily closing an already authenticated link.

## Redis data model

The following keys are central to the current implementation. Redis is shared state, so use a namespace or separate Redis database when running multiple unrelated environments.

| Key pattern | Type | Meaning | Lifetime |
| --- | --- | --- | --- |
| `db:messages:{user_id}:{message_id}` | String | Buffered emitted message payload | 7 days |
| `db:messages:index:{user_id}` | Set | Message IDs buffered for a user | Depends on members |
| `stream:messages:{user_id}` | Stream | Local live-delivery history | Approx. 1,000 entries |
| `online:users` | Sorted set | User presence lease scores | Pruned by score |
| `websocket:active` | Sorted set | Active connection lease scores | Pruned by score |
| `websocket:user:{user_id}` | String | Current user connection ID | Presence TTL |
| `s2s:peers` | Hash | Cached federation peer records | Persistent until replaced |
| `s2s:nonce:{sender_id}` | Sorted set | Federation replay nonces | Nonce TTL |
| `updates:annotator` | Stream | Pending update events | Explicitly acknowledged/deleted |
| `update:{update_id}` | String | Update JSON body | `UPDATE_EXPIRATION` |
| `comments:{update_id}` | List/collection | Comments for an update | Application-managed |
| `progress:{update_id}` | Hash | Interaction counters | Update expiration |
| `null:auth:challenge:{id}` | String | One-time sign-in challenge | 60 seconds |
| `refresh:{id}` | String | Refresh session state | Refresh lifetime |

Redis is not a backup. For production, configure persistence, monitoring, access control, and a recovery plan appropriate to the durability requirements of the deployment.

## Security model

The intended security boundaries are:

- User API routes trust only a verified access token subject.
- User message storage is keyed by the authenticated subject, so a caller cannot choose another user's buffer key through the public route.
- Federation trusts only a peer public key obtained from the local directory cache.
- Federation envelopes are signed, time-bounded, and nonce-protected against replay.
- Server authentication keys and federation keys are distinct key domains.
- OTP values have short lifetimes and limited verification attempts.
- Rate limiting uses Redis Lua scripts to make counter updates atomic.
- Request bodies are restricted to JSON and capped at 20,000 bytes by middleware.

### Production hardening checklist

Before production deployment, review at least the following:

- Replace every example or development secret with generated secret material.
- Remove any committed `.env` file and rotate credentials that have ever been exposed.
- Restrict CORS origins instead of allowing `*`.
- Put the service behind TLS and a proxy with appropriate WebSocket and SSE timeouts.
- Replace the development OTP printer with a real provider.
- Confirm that client logs never include access tokens, refresh tokens, private keys, or plaintext that should remain private.
- Configure Redis authentication/TLS, persistence, memory limits, and key eviction policy.
- Review the public federation directory and peer-key rotation process.
- Add automated tests for authentication, message ownership, federation replay, and route authorization.
- Review the request-size limit for all media-related routes; the global middleware limit applies to request bodies.

## Rate limiting and request limits

`app/rules.py` maps paths to staged limits such as `60-1_200-5`. Each pair means a request count followed by a window in minutes. The limiter uses a Redis Lua script and generally keys authenticated requests by user ID, falling back to IP address and a stable user-agent digest.

Important application-level limits include:

- Body size: 20,000 bytes.
- Body read timeout: 5 seconds.
- Recipients per message: 1,000.
- Message pull acknowledgment body: 100 IDs.
- Message stream maximum length: approximately 1,000 entries.
- Presence query IDs: 100.
- User WebSocket admission: 100 connection attempts per 10-second window by default.
- One active user WebSocket connection per user.

Rate-limit behavior returns HTTP 429 after a bounded delay. WebSockets bypass HTTP middleware and enforce admission separately in their route code.

## Background tasks and shutdown

The process owns long-lived tasks for:

- refreshing the federation directory;
- sweeping stale server-to-server socket state;
- maintaining outbound peer connections where escalation is active.

Uvicorn reload mode starts and stops application processes repeatedly. Use it for development only, and make sure Redis keys from previous runs do not confuse local testing. Graceful shutdown cancels the tasks and closes Redis, but external clients should still tolerate reconnects and duplicate message observations.

## Scripts and bot harness

The script-specific guide is in [scripts/README.md](scripts/README.md). The most useful commands are:

```bash
python scripts/auto_bot.py --bots 3 --run-for 60
python scripts/auto_bot.py --target-user <user-id> --target-public-key <base64-key>
python scripts/auto_bot.py --bots 4 --handshake --run-for 120
python scripts/create_root_user.py
python scripts/create_server_keys.py
python scripts/create_federation_keys.py
```

The bot writes account records, request logs, inbox/outbox logs, and per-bot cryptographic state below its configured data directory. Treat those files as sensitive: the bot intentionally records information that can include tokens, keys, message content, and session state.

## Development workflow

### Start the service

```bash
uvicorn app.main:app --reload
```

### Inspect the API contract

Open `http://127.0.0.1:8000/docs` after startup. FastAPI generates the OpenAPI document from the mounted routers and Pydantic models.

### Check the WebSocket manually

`test/check.py` contains a small WebSocket connectivity probe. Replace its token and run it against a running local server:

```bash
python test/check.py
```

### Make changes safely

When changing a route:

1. Check the route's authentication dependency.
2. Check the matching rate-limit rule.
3. Check the Pydantic input/output model.
4. Check Redis key ownership and TTL behavior.
5. Check both REST and WebSocket paths if the behavior is message-related.
6. Exercise the route through `/docs` or a focused client script.

There is currently no comprehensive automated test suite in this repository. Manual checks and the bot harness are useful, but they do not replace route-level, storage-level, and federation security tests.

## Troubleshooting

### The application exits during startup

Check Redis first. The startup hook calls `PING` and raises if `REDIS_URL` is unreachable. Then check that required authentication or federation key material exists either in environment variables or in the expected PEM files.

### `GET /api/messages` returns an empty list

Confirm all of the following:

- the access token subject is the intended recipient;
- the sender targeted the correct `userId` and `serverId`;
- the message was not already acknowledged;
- the seven-day message key has not expired;
- the destination server was present in the federation peer cache;
- the sender did not receive a forwarding error.

### A WebSocket is rejected

Check that the token is an access token, not a refresh or annotator token. Confirm the token is supplied in the `Authorization` header or `token` query parameter. A user may have only one active socket, and admission protection may reject a rapid reconnect storm.

### Federated messages do not arrive

Check the cached peer record, destination URL, public-key encoding, clock skew, nonce state, and the sender's federation private key. A stale timestamp, previously used nonce, unknown peer, or invalid signature causes the envelope to be rejected.

### SSE disconnects unexpectedly

Check the reverse proxy's read timeout and buffering settings. The endpoint emits keepalive comments, but the proxy must allow long-lived responses and disable response buffering for `text/event-stream`.

### Rate limits appear too aggressive

Inspect the matching path in `app/rules.py`. Authenticated requests are keyed by user ID; unauthenticated requests use IP and a user-agent digest. Multiple application instances share counters through Redis.

## Known implementation boundaries

These are current properties of the repository, not promises of a finished production platform:

- The global CORS policy is permissive.
- Development OTP delivery prints the OTP instead of sending it.
- The root health endpoint does not perform a full dependency health check.
- Message acknowledgment is batch-oriented; there is no dynamic single-message delete route yet.
- Acknowledging a message removes its indexed buffer copy, not every historical Redis Stream entry.
- Some older script documentation refers to SSE paths that differ from the current route names; verify routes against FastAPI `/docs` and the route modules before integrating a client.
- The visible test coverage is small and includes a manual WebSocket check rather than a full automated suite.
- Local key files and bot data can contain high-value secrets and should not be committed or shared.

## License and contribution notes

No license or contribution policy is declared in the current repository. Add the intended license, supported deployment targets, and contribution checks before distributing the project outside its current development environment.
