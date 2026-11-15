# NULL KIB Protocol

**Version:** 1 (`protocolVersion = 1`)
**Status:** Draft, derived from the NULL-KIB (Python) reference and the Symbiote (Elixir) port
**Audience:** implementers of a KIB server, a client, an annotator, or the coordinator

This document is the contract. If the Python and Elixir servers disagree with it, one of them has a bug, or this document needs a decision recorded in [§17](#17-open-decisions). The key words **MUST**, **MUST NOT**, **SHOULD**, **MAY** are used as in RFC 2119.

---

## Contents

1. [Scope and goals](#1-scope-and-goals)
2. [Roles and trust model](#2-roles-and-trust-model)
3. [Conventions](#3-conventions)
4. [Cryptographic primitives](#4-cryptographic-primitives)
5. [Authentication](#5-authentication)
6. [Messaging](#6-messaging)
7. [User WebSocket](#7-user-websocket)
8. [Federation](#8-federation)
9. [Public updates](#9-public-updates)
10. [Annotation](#10-annotation)
11. [Media](#11-media)
12. [Moderation and admin](#12-moderation-and-admin)
13. [Limits and rate limiting](#13-limits-and-rate-limiting)
14. [Retention and expiry](#14-retention-and-expiry)
15. [Errors](#15-errors)
16. [Conformance](#16-conformance)
17. [Open decisions](#17-open-decisions)
18. [Appendices](#18-appendices)

---

## 1. Scope and goals

A **KIB server** is a community server in a federated network. It:

1. admits users who hold a valid **passport** from the central **Null Service**;
2. stores and relays **opaque** (end-to-end encrypted) messages it cannot read;
3. hosts a **public, plaintext feed** of short-lived posts with comments;
4. brokers **object-storage capabilities** for media (it never touches file bytes);
5. exchanges messages with other KIB servers over authenticated WebSocket links.

Design goals:

- **Servers are untrusted relays for private content.** Message bodies are ciphertext.
- **Identity is attested centrally and enforced locally** (passports, bans, invite pins).
- **Durability before connectivity.** A message is persisted before any network step that could fail.
- **Delivery is at-least-once.** Clients deduplicate.
- **Cheap to self-host.** One process, one SQL database, optional object storage.

Non-goals: server-side message search, server-side key custody, clustering semantics (a node is a single logical server; see [§17](#17-open-decisions)).

---

## 2. Roles and trust model

| Role | Description | Trusted for |
|---|---|---|
| **Null Service** (coordinator) | Issues passports; mints single-use link tokens; lists servers | Identity, peer introduction |
| **KIB server** | This document's subject | Delivery, storage of ciphertext, moderation of public posts |
| **Client** | Mobile/desktop app holding user keys | Encryption, key exchange, ratchet state |
| **Annotator** | Automated account that labels public posts | Content categories and safety flags |
| **Admin** | Operator of one KIB server | Bans, invite pins, server-owner posts |
| **Peer** | Another KIB server | Only what its link handshake proved |

Trust rules:

- A KIB server MUST NOT be able to read message bodies. It MUST treat `message` as an opaque string.
- A server MUST NOT accept a peer's identity from the peer's own claim. A peer is authenticated by the coordinator-minted token plus a signature ([§8](#8-federation)).
- A user token is only evidence of a past successful challenge on this server. Bans MUST override it ([§12.1](#121-bans)).
- The annotator and admin are separate identities with separate token types.

---

## 3. Conventions

### 3.1 Transport

- All endpoints live under the prefix `/api`, except the health route `GET /`.
- Request and response bodies are JSON (`application/json`). A request that has a body and any other content type MUST be rejected with **415** `{"detail":"Only application/json is allowed"}`.
- WebSocket frames are JSON text frames. Binary frames MUST be ignored.
- Servers MUST send `x-request-id` on every HTTP response. A client-supplied `x-request-id` is honoured only if it matches `[A-Za-z0-9_-]{1,64}`.

### 3.2 Identifiers and time

| Item | Rule |
|---|---|
| User id (`sub`) | 1 to 36 bytes, valid UTF-8, no control characters (< 0x20, 0x7F). Normally a UUID. The value `server_owner` is reserved ([§12.2](#122-the-reserved-identity)). |
| Update / comment / pin / object ids | Server-generated UUID v4 strings |
| `messageId`, `logicalId`, `conversationId`, `nonce` | Client-chosen, ≤ 36 chars |
| Body ids (`body_id`) | Server-generated, never client-controlled |
| Timestamps | Integer **epoch seconds**, UTC. No timezone handling anywhere in the protocol |
| `expires` on update responses | **Lifetime in seconds**, not a timestamp |

### 3.3 Encodings

| Name | Definition |
|---|---|
| `b64url` | RFC 4648 URL-safe base64, **no padding** on output. Decoders MUST accept missing padding |
| `b64` | Standard base64 with padding (used for peer public keys) |
| `hex` | Lowercase hexadecimal on output; decoders SHOULD accept either case |

### 3.4 Strings

Servers MUST reject any string containing a NUL (`U+0000`) with 422. Pydantic-style `max_length` limits in this document are **characters**.

### 3.5 Canonical JSON

Where bytes must be reproducible (legacy envelope signatures), serialize with sorted keys, separators `(",", ":")`, `ensure_ascii = false`, UTF-8.

---

## 4. Cryptographic primitives

| Use | Primitive |
|---|---|
| User identity, challenge answer | Ed25519 |
| Passport signature (Null Service) | Ed25519 |
| Server link handshake signature | Ed25519 (the server key) |
| Session tokens | HMAC-SHA256 (HS256 JWT) with a server secret ≥ 32 bytes |
| Invite pin storage | SHA-256 (see [§17](#17-open-decisions) for the HMAC recommendation) |
| Client message crypto (informative) | X25519, HKDF-SHA256 ratchet (`NULL/v1/*` info strings), XChaCha20-Poly1305 |

Public keys are carried as **raw 32 bytes**: `b64url` in passports and challenge records, `b64` in link handshakes and the peer directory. Servers MUST NOT accept a key that does not decode to exactly 32 bytes.

---

## 5. Authentication

### 5.1 Passport

A passport is `b64url(payload_json) "." hex(signature)`.

- `signature` is an Ed25519 signature by the Null Service over the **exact payload bytes** that were `b64url`-encoded (no re-serialization).
- Payload fields:

| Field | Type | Rule |
|---|---|---|
| `typ` | string | MUST equal `"passport"` |
| `v` | integer | MUST equal `1` |
| `sub` | string | User id, see [§3.2](#32-identifiers-and-time) |
| `pub` | string | `b64url` of the user's raw 32-byte Ed25519 public key |
| `exp` | number | Epoch seconds; passport is invalid when `exp` < now |

A server MUST verify the signature, `typ`, `v`, `exp`, the `sub` rules and the `pub` length before trusting any field.

### 5.2 Sign-in (two steps)

**Step 1: `POST /api/auth/server-entry`**

Request:

```json
{ "passport_token": "<passport, ≤500>", "userId": "<≤40>", "invite_pin": "<optional, ≤10>" }
```

Checks, in this order. The first failure ends the request:

| # | Check | Failure |
|---|---|---|
| 1 | Private server and `invite_pin` absent | 403 `Invite pin required` |
| 2 | Passport valid ([§5.1](#51-passport)) | 403 `Invalid passport` |
| 3 | `sub` not banned | 403 `Account banned` |
| 4 | `userId` is not `server_owner` | 403 `Invalid passport` |
| 5 | `userId == sub` | 403 `Invalid passport` |
| 6 | Server user cap not reached for a new user (optional feature) | 403 `Server is full` |
| 7 | Entry rate limit: ≤ 10 per minute per IP+user | 429 |
| 8 | Private server: invite pin valid ([§12.3](#123-invite-pins)) | 403 `Invalid invite pin` |

The pin check MUST come after the rate limiter. A server MUST NOT reveal why a pin failed.

Success, **200**:

```json
{ "challenge_id": "<b64url of 32 random bytes>", "challenge": "<b64url of 32 random bytes>", "expires_in": 60 }
```

The server stores `{challenge, user_id, public_key}` under `challenge_id` for 60 seconds. `challenge_id` MUST be unguessable.

**Step 2: `POST /api/auth/server-challenge`**

Request:

```json
{ "challenge_id": "<≤128>", "answer": "<b64url Ed25519 signature over the raw challenge bytes, ≤200>" }
```

- The server MUST consume the challenge atomically (get-and-delete). A wrong answer burns the challenge.
- Missing/expired/used challenge: **401** `Invalid or expired challenge`.
- Bad signature or malformed record: **401** `Invalid answer`.

Success, **200**:

```json
{ "access_token": "<jwt>", "refresh_token": "<jwt>", "expires": 86400 }
```

`expires` is the access-token lifetime in seconds.

### 5.3 Tokens

All tokens are HS256 JWTs. Verifiers MUST accept only `HS256`, MUST require a numeric `exp`, and MUST reject on wrong `type`.

| `type` | Used for | Required claims | Lifetime |
|---|---|---|---|
| `access` | User HTTP and WebSocket | `sub, jti, iat, exp, type` | 24 h after sign-in |
| `refresh_token` | Obtaining a new session | `sub, jti, rid, iat, exp, type, stype` | 7 days (user) |
| `annotator` | Annotator routes | `sub, jti, iat, exp, type` | 10 days at login, 24 h on refresh |
| `admin` | Admin routes | `sub, iat, exp, type` (`jti` RECOMMENDED) | 60 min |

- `jti` identifies a **session**; access and refresh tokens of one session share it.
- `rid` identifies one refresh token's server-side row.
- `stype` records which access type rotation must reissue (`access` or `admin`).

### 5.4 Revocation and rotation

- **Revoke:** record `jti` in a blocklist (retain ≥ 30 days). Every verifier MUST check the blocklist for `access`, `annotator`, and `refresh_token` types, and for `admin` tokens that carry a `jti`.
- **Rotation:** a refresh token is single use. Consuming it deletes its `rid` row and issues a new pair with the **same `jti`**.
- **Reuse detection:** presenting a refresh token whose `rid` row is missing MUST block the whole `jti` and return **401** `Refresh token reuse detected`.
- A server that restarts MUST NOT silently forget the blocklist or refresh rows (see [§17](#17-open-decisions), D2).

### 5.5 Annotator login

`POST /api/annotator_login` with `{annotator_id ≤32, annotator_password ≤32}`. Credentials MUST be compared in constant time. Wrong credentials: **401** `Unauthorised`. Success returns `{ "access_token", "refresh_token" }` (annotator access, 10 days; refresh, 30 days).

`POST /api/annotator_refresh` takes the **annotator's own** refresh token as bearer and returns a rotated pair (access 24 h, refresh 3 days). A refresh token whose `sub` is not the configured annotator id MUST be refused (**401** `Invalid token`).

### 5.6 Admin login

`POST /api/admin/admin_login` with `{username ≤64, password ≤128}`. Constant-time comparison; both comparisons MUST run regardless of the first result. **401** `Invalid Credentials`. Success:

```json
{ "access_token": "…", "refresh_token": "…", "token_type": "bearer", "expires_in": 3600, "refresh_expires_in": 86400 }
```

`POST /api/admin/admin_refresh` rotates an admin refresh token. A refresh token whose `stype` is not `admin` MUST be refused with **403** `Not an admin session`.

### 5.7 Bearer handling

Credentials are read from `Authorization: Bearer <token>`. A missing or empty token is **401** `Missing bearer token`. Wrong type is **401** `Invalid token type` (annotator routes: `Wrong token type`). Expired: **401** `Token expired`. Other failures: **401** `Invalid token`. Revoked: **401** `Session revoked`.

---

## 6. Messaging

### 6.1 `Message` (client → server)

| Field | Type | Rule |
|---|---|---|
| `recipient_ids` | `[{userId ≤36, userName? ≤50}]` | 1 to 1000 items |
| `serverId` | string | Destination server. Equal to this server's id means local delivery |
| `messageId` | string | ≤ 36 |
| `logicalId` | string | ≤ 36, groups edits of one logical message |
| `conversationId` | string | ≤ 36 |
| `messageType` | integer | 0 to 38, see [Appendix A](#a-message-types) |
| `message` | string | Opaque. Maximum 1,000,000,000 characters at the model level; see [§13.1](#131-hard-limits) for the transport limit |
| `messageOrder` | integer? | Optional, ≤ 10,000,000,000 |
| `nonce` | string | ≤ 36 |
| `senderSequence` | integer | ≤ 10,000,000,000 |

### 6.2 `MessageEmit` (server → recipient)

The server adds fields from authenticated context. Clients MUST NOT be able to set them.

```json
{
  "sender_id": "<token sub>",
  "conversation_id": "<conversationId>",
  "messageId": "…", "logicalId": "…",
  "messageType": 1,
  "message": "<opaque>",
  "messageOrder": null,
  "nonce": "…",
  "timestamp": 1760000000,
  "protocolVersion": 1,
  "serverId": "<this server's id>",
  "senderSequence": 3
}
```

### 6.3 Sending

`POST /api/message` (user token), or the same document over the WebSocket. Response **200**:

```json
{ "messageId": "…", "timestamp": 1760000000, "forwarded": [], "forward_errors": {} }
```

Required order of operations:

1. Build one `MessageEmit`.
2. **Persist:** write one body row and one inbox row per unique recipient in **one transaction**. A recipient that already holds `(recipient, messageId)` is skipped, so retries are safe. A server MUST NOT use the client `messageId` as the key of a shared body row.
3. **Local destination** (`serverId` equals this server): push the payload to each recipient's live channel.
4. **Remote destination:** hand to federation ([§8.5](#85-delivery-state-machine)). A forwarding failure MUST NOT fail the request; it is reported in `forward_errors`.

The server MUST NOT block the response on a slow peer handshake beyond a bounded time (see [§17](#17-open-decisions), D6).

### 6.4 Receiving and acknowledging

- `GET /api/messages` returns a JSON array of every unexpired `MessageEmit` held for the caller, oldest arrival first.
- `POST /api/messages/ack` takes a bare JSON array of up to 100 `messageId` strings and returns `{ "deleted": n }`. It deletes only the caller's inbox rows, then any body that no inbox row references.

Client contract: **ack only after persisting locally; deduplicate by `messageId`.** Delivery is at-least-once, and the same message may arrive twice around a reconnect.

### 6.5 Presence

`POST /api/presence` takes a bare JSON array of up to 100 user ids and returns `{ "<id>": true|false }`. A user is online while their connection lease is in the future ([§7.3](#73-connection-lease)).

---

## 7. User WebSocket

Endpoint: `GET /api/messages/ws` (upgrade). Credentials: `Authorization: Bearer <access>` or `?token=<access>`.

### 7.1 Admission

In order: admission rate limit, token present, token valid and not banned, accept, acquire lease.

- Failures **before accept** MUST present as an HTTP **403** at the handshake.
- A server MUST verify the token **before** counting the attempt against any shared admission budget, and SHOULD key admission per IP and per user so unauthenticated clients cannot exhaust it.
- A random jitter (0 to 0.1 s) before admission is RECOMMENDED to smooth reconnect storms.

### 7.2 Frames

| Direction | Frame | Meaning |
|---|---|---|
| C→S | `{"type":"ping"}` | Keepalive |
| S→C | `{"type":"pong"}` | Reply |
| C→S | a `Message` document | Send, as in [§6.3](#63-sending) |
| S→C | `{"message_sent": {…send result…}}` | Result of a send |
| S→C | `{"message": <MessageEmit>}` | Inbound message |
| S→C | `{"error":"invalid message"}` | Unparseable or invalid frame; the socket stays open |

On connect the server MUST first flush the persisted backlog, then stream live. The live subscription MUST be established **before** the backlog is read so nothing is missed; duplicates are acceptable.

### 7.3 Connection lease

- One user holds at most one live socket. A new socket **displaces** the old one; it does not get refused.
- Presence is a lease of `PRESENCE_TTL_SECONDS` (default 20 s), refreshed by every frame in either direction. Clients SHOULD send `ping` about every 10 s.
- At the global cap, the **longest-lived** sockets are dropped to make room; the newcomer is admitted.
- A displaced socket is not notified directly. It MUST detect loss of its lease within half a TTL and close with code **1013** `Connection replaced`.

| Close code | Meaning |
|---|---|
| 1013 | Replaced by a newer connection, or the cap could not be cleared |
| 1008 | Policy violation (used on the federation socket) |

---

## 8. Federation

Servers exchange messages only over **authenticated WebSocket links**. There is no REST message path.

### 8.1 Objects

**`PeerServer`** (directory entry)

```json
{ "serverId": "<1..64>", "serverUrl": "<absolute http(s) URL, ≤150, no trailing slash>", "publicKey": "<b64 raw 32 bytes, ≤2048 chars>" }
```

**`LinkCall`**

```json
{
  "serverId": "<1..64>",
  "token": "<1..64>",
  "signature": "<128 hex chars: Ed25519 over the UTF-8 bytes of token>",
  "publicKey": "<b64 raw 32 bytes, 40..128 chars>"
}
```

**`LinkResponse`**

```json
{ "serverId": "<≤64>", "publicKey": "<≤128>", "serverUrl": "<absolute http(s) URL, ≤150>" }
```

**`FederationEnvelope`** (every frame after the handshake)

```json
{
  "senderId": "<≤64>",
  "message": { "…": "MessageEmit" },
  "recipients": [{ "userId": "…", "userName": "…" }],
  "timestamp": 1760000000,
  "nonce": "<≤64>",
  "signature": ""
}
```

`signature` is empty on socket links: the handshake authenticated the channel and every frame is bound to the pinned peer. A server MAY still verify a legacy signature computed over `{senderId, message, recipients, timestamp, nonce}` in canonical JSON ([§3.5](#35-canonical-json)); `recipients` MUST be inside the signed set.

### 8.2 Coordinator interface (consumed by KIB servers)

| Call | Purpose |
|---|---|
| `POST /api/servers/link/challenge` `{server_id}` → `{challenge, access_token}` | Start a link; both values are stored under the caller's id |
| `POST /api/servers/link` `{server_id, access_token, challenge_result, connect_server_id}` → `{token, server_url}` | Redeem the challenge. `challenge_result` is `hex(Ed25519(challenge))` signed with the caller's registered server key. Mints a token under the **peer's** id and returns the peer's URL |
| `POST /api/servers/link` `{server_id}` → `{token, public_key?}` or **404** | Fetch the pending token for `server_id`. 404 means none pending |
| `GET /api/servers-open` → `{servers:[{server_id, server_url}]}` | Public server list |

### 8.3 Link handshake

Let **A** be the initiator and **B** the recipient.

1. A → coordinator: challenge request; A signs the challenge; A redeems it for `token` and B's URL.
2. A → B: `POST /api/federation/link` with `LinkCall{serverId=A, token, signature=sign(token), publicKey=A's key}`.
3. B verifies, in this order:
   1. `token` equals B's pending token at the coordinator (constant-time compare), else reject;
   2. `signature` verifies over `token` under `publicKey`, else reject;
   3. if the coordinator returned a registered key for A and both decode to 32 bytes but differ, reject;
   4. A is in the coordinator's server list (to learn A's URL), else reject.
4. B **pins** `(A.id, A.url, A.publicKey)`, answers `LinkResponse`, then **dials** `wss://A/api/federation/ws` in the background.
5. A checks that B's returned key is not A's own key echoed back, then pins B.
6. A waits (bounded, default 8 s) for B's inbound dial, then drains its outbox over that socket.

All rejections MUST present identically (**401** `Link rejected` over HTTP; close `1008` over WebSocket). A server MUST NOT reveal which check failed.

### 8.4 Link WebSocket

Endpoint: `GET /api/federation/ws`.

1. The dialer sends header `X-Federation-Sender: <dialer's own server id>`.
2. The first text frame MUST be a `LinkCall` within **10 seconds**, otherwise close `1008`.
3. If the header is present it MUST equal `LinkCall.serverId`, otherwise close `1008`.
4. The acceptor verifies the hello against the **dialing peer's** pending token (step 3 of [§8.3](#83-link-handshake), with the dialer's id), pins the caller, registers the socket as its live link, and replies with a `LinkResponse` frame.
5. Every later text frame MUST be a `FederationEnvelope` whose `senderId` equals the id bound at handshake. A malformed frame or a mismatched sender MUST be dropped and logged; the link stays up.
6. There is no keepalive. A link ends after `S2S_WS_IDLE_SECONDS` without traffic (default 300 s). The receive timeout is idle + 30 s. Servers SHOULD count **received** frames toward idleness, not only sent ones.
7. One link per peer per server. A new inbound dial replaces a stale entry.

Inbound admission is rate-limited (default 1000 opens per 10 s window) and MUST be a rate, not a concurrency cap.

### 8.5 Delivery state machine

For each outbound federated message:

1. **Open link in this process:** send the envelope at once; nothing is queued.
2. **Otherwise** write the envelope to the durable outbox **before** any handshake step. Then, single-flight per peer, run [§8.3](#83-link-handshake), wait for the dial, and drain.
3. Rows that cannot be sent wait for the sweeper (default every 15 s), which re-establishes links for pending targets.
4. Rows are claimed individually so several workers never double-send.

Inbound delivery (`deliver_inbound`):

- All recipients are local by definition.
- It MUST **persist first**, then push live. A retry after a partial failure is safe because storage is idempotent per `(recipient, messageId)`.
- It MUST NOT forward. This is what prevents loops.

**Delivery guarantee (normative).** A conforming server MUST provide at-least-once delivery to a connected peer. Therefore a sender MUST delete an outbox row only after the receiver acknowledges persistence. See [§17](#17-open-decisions), D4 for the ack frame, which neither current implementation has.

---

## 9. Public updates

Updates are public, plaintext posts. They are **not** messages and are never encrypted by the server.

### 9.1 Posting: `POST /api/updates` (user token)

```json
{
  "nickname": "<≤15>",
  "avatar": "<optional ≤100>",
  "media": false,
  "text": "<≤10000>",
  "categories": ["<Appendix B>", "…"],
  "hashtag": "<optional ≤300, comma-separated>"
}
```

- A banned caller MUST get **403** `Account banned` even with a still-valid token.
- The author is taken from the token and stored server-side.
- `media` is only a flag; bytes go through [§11](#11-media).

Response **200**:

```json
{ "update_id": "…", "user_id": "…", "nickname": "…", "avatar": "", "text": "…", "expires": 604800, "media": false, "annotations": null, "safety": null, "annotated": false }
```

### 9.2 The feed (public, unauthenticated GET)

| Route | Filter |
|---|---|
| `GET /api/get_updates/{num}` | none |
| `GET /api/get_updates/category/{category}/{num}` | one category |
| `GET /api/get_updates/hashtags/{hashtags}/{num}` | one hashtag (≤ 20 chars) |
| `GET /api/get_updates/user/{user_id}/{num}` | one author (32 to 36 chars) |
| `GET /api/get_update/{update_id}` | one post, same document shape |

**Buckets.** A bucket is a fixed window of 100 sequence numbers. `num` is the bucket's inclusive **upper** bound: `num = 200` returns rows with `seq` in `(100, 200]`, newest first.

- `num` MUST be `0` or a positive multiple of 100; anything else is **400** `num must be 0 or a positive multiple of 100`. A non-integer `num` is **422**.
- `num = 0` means "the oldest bucket that has matching posts".
- If the requested bucket has no matching live rows, the server MUST fall back to the bucket containing the **oldest** matching live row, and report that bucket's upper bound.
- `next_num` is always rounded **up** to a bucket upper bound. If nothing matches at all: `{"updates": [], "next_num": 0}`.
- Unknown category: **400** `Unknown update category`.

Response:

```json
{ "updates": [ { "update_id": "…", "seq": 5501, "nickname": "…", "avatar": "…", "user_id": "…",
                 "media": false, "text": "…", "categories": ["news"], "hashtag": "…",
                 "annotated": true, "annotations": [{"category":"news","score":0.9}],
                 "safety": [{"name":"…","intensity_percent":10,"context":"descriptive"}] } ],
  "next_num": 5600 }
```

**Caching (normative).** Feed responses MUST carry `Cache-Control: public, max-age=0, s-maxage=120, must-revalidate`. A server-side cache MAY store a bucket but:

- it MUST NOT serve a bucket past the earliest `expires_at` of any post in it;
- every mutation that can change a bucket (post, delete, edit, extend, annotate, admin post, expiry sweep) MUST refresh or invalidate every cached bucket that record can appear in, **for all write surfaces** (HTTP routes and admin consoles alike);
- empty results MAY be cached but SHOULD carry a short lifetime, and the cache MUST be bounded.

Whether unannotated posts appear in feeds is a product rule; see [§17](#17-open-decisions), D5.

### 9.3 Comments

| Route | Auth | Behaviour |
|---|---|---|
| `POST /api/comment_to_post` | user | Top-level comment. Extends the post's expiry; notifies the post owner and any mentioned user |
| `POST /api/comment_to_comment` | user | Reply. Requires `reply_to` naming an existing comment on the **same** update. Notifies only the mentioned user |
| `GET /api/check_comments/{update_id}` | none | All comments, oldest first. Cache header as in [§9.2](#92-the-feed-public-unauthenticated-get) |
| `POST /api/delete_comment` | user | Only the comment's author may delete |

Request body (`Comment`): `{ update_id ≤40, reply_to? ≤40, at_user? (32..36 chars), media=false, nickname? ≤15, avatar? ≤100, text }`.

Response (`CommentResponse`): `{ update_id, comment_id, user_id, nickname, avatar, text, media, reply_to, at_user }`.

Errors: missing/expired post **404** `Update not found or expired`; missing `reply_to` on a reply **400** `reply_to is required`; unknown parent **404** `Parent comment not found or expired`; foreign comment **403** `Not the author of this comment`; unknown comment **404** `Comment not found`.

A comment append MUST be idempotent on `comment_id`. Comments live outside the SQL tables (embedded KV store) and MUST be removed when their post is deleted or expires.

### 9.4 Progress and reactions

- `POST /api/check_update_progress?update_id=…` → `{update_id, views, likes, follows, dislikes}`.
- `POST /api/mark_update_read` with `{update_id, like?, follow?, dislike?, unfollow?}` (booleans, default false) → `{update_id, recorded: true}`.
  - A **view** counts at most once per `(update, user)`; the composite key is the guard.
  - Counters change only by atomic increments, never read-modify-write.
  - `unfollow` decrements `follows`, clamped at 0, and wins over `follow` in the same request.
  - Likes, follows and dislikes are **not** deduplicated.

### 9.5 Reports

`POST /api/report-post` with `{update_id, category, report? ≤100}`; `category` is one of [Appendix D](#d-report-categories). Idempotent per `(update, reporter)`. Returns `{update_id, reported: true}`.

### 9.6 Deleting

`POST /api/delete_update` with `{update_id}`. Accepts a user **or** admin token.

| Case | Result |
|---|---|
| Missing or expired | 404 `Update not found or expired` |
| User token, not the author | 403 `Not the author of this update` |
| Author, or admin | 200 `{update_id, deleted: true}` |

Children (categories, views, reports) are removed with the row; cached comments and affected feed buckets MUST be cleaned in the same operation.

### 9.7 Notifications

`GET /api/notifications` (user) atomically returns **and clears** the caller's queue, with `Cache-Control: private, no-store`.

```json
{ "notifications": [ { "type": "comment", "update_id": "…", "comment_id": "…", "user_id": "…", "nickname": "…", "mentioned": false } ] }
```

A commenter is never notified of their own comment. A server SHOULD bound the queue per user.

---

## 10. Annotation

An **annotator** labels posts. Annotation is write-once-per-update in effect and MUST be idempotent: repeating it is safe, preserves counters, and refreshes the post's expiry.

**Normative interface** (annotator token required):

| Route | Purpose |
|---|---|
| `GET /api/updates/subscribe` | Server-Sent Events: unannotated posts, with replay of unacknowledged ones on reconnect |
| `POST /api/updates/ack` `{update_id}` | Mark a post as handed off. `{acknowledged: bool, update_id?}` |
| `POST /api/annotation` | Apply labels |

SSE event:

```text
id: <stream id>
event: update
data: {"update_id","user_id","nickname","media","text","categories","hashtag"}

: keepalive         (every 15 s when idle)
```

Annotation body (`SentAnnotations`):

```json
{
  "update_id": "…",
  "user_id": "<ignored: the author was fixed at post time>",
  "annotations": [{ "category": "<Appendix B>", "score": 0.0 }],
  "safety": [{ "name": "<Appendix C>", "intensity_percent": 0, "context": "<Appendix E>" }]
}
```

`intensity_percent` is an integer 0 to 100. `score` is a number.

Effects, atomically: set `annotated = true`, store `annotations` and `safety`, extend `expires_at` to `now + UPDATE_EXPIRATION`, replace the post's category rows with the distinct annotated categories, then refresh feed buckets for **both** the old and the new record state. Missing or expired post: **404** `Update not found or expired`. Success: `{"message": "Updated"}`.

The pending set MUST survive a restart. See [§17](#17-open-decisions), D1.

---

## 11. Media

The server never handles file bytes. It issues short-lived S3-compatible capabilities and verifies sizes.

### 11.1 Upload authorization: `POST /api/authorizations` (user)

```json
{ "media_type": "image|video|audio|file", "declared_size": 1, "encrypted": false }
```

Per-type maximum (environment MAY lower, never raise): image 1,000,000; video 250,000,000; audio 50,000,000; file 250,000,000 bytes. An `encrypted` upload adds a 16-byte tag allowance. `declared_size` above the allowance: **413**.

Order of operations:

1. Enforce the per-user upload history and cooldown; deny with **429** and `Retry-After`.
2. **Insert the `pending` authorization row before signing**, so every issued capability is accounted for.
3. Advance the per-user quota counter (row-locked): backoff of `MEDIA_BACKOFF_MINUTES` (default 2, 4, 8) between authorizations inside a two-hour window; every 20th issue checks the UTC-day byte total against `MEDIA_DAILY_QUOTA_BYTES` (default 1 GiB) and may block until the next UTC midnight.
4. Return presigned `PUT` (1 h) and `DELETE` (7 d) URLs.

Response:

```json
{ "object_id": "…", "upload_url": "…", "delete_url": "…", "upload_expires_at": 0, "delete_expires_at": 0,
  "authorized_maximum": 0, "recorded_size": 0, "quota_check_interval": 20,
  "rate_limit": { "window_seconds": 7200, "backoff_minutes": ["2","4","8"] },
  "daily_quota_bytes": 1073741824 }
```

Object key: `<user_id>/<object_id>.<ext>` with `ext` of `enc`, `webp`, `mp4`, `mp3`, `bin`.

Unconfigured storage: **503** `Media storage is not configured`.

### 11.2 Download: `GET /api/{object_id}/download` (owner only)

1. Owner and status (`pending` or `available`) and retention check, else **404** `Media is unavailable`.
2. `HEAD` the object. Not found: **404** `Media is not uploaded yet`. Other failures: **503**.
3. If actual size exceeds `authorized_maximum × 1.30`: mark `rejected`, delete the object (`deleted` or `delete_pending`), **413**.
4. Otherwise, update with a conditional write, mark `available`, and return `{download_url, expires_at}`.

### 11.3 Delete: `DELETE /api/{object_id}` (owner only)

Foreign or unknown: **404** `Media not found`. Already deleted: **204**. Storage failure: mark `delete_pending`, **503** `Media deletion queued for retry`. Success: **204**.

### 11.4 Background verification

A worker periodically verifies `pending` rows (promote to `available`, reject oversized, expire stale), retries `delete_pending`/`rejected`/`expired` deletions, and removes objects past their 7-day retention. Every state change MUST be conditional on the status the worker last read.

---

## 12. Moderation and admin

### 12.1 Bans

A ban is a durable record `{user_id, reason ≤200, banned_by, banned_at}`.

A banned user MUST be refused at **server entry**, on **every authenticated route**, and at **WebSocket admission**. A token issued before the ban MUST stop working (see [§17](#17-open-decisions), D3).

Routes (admin token): `POST /api/admin/ban {user_id, reason?}` → `{user_id, banned: true}`; `POST /api/admin/unban {user_id}` → `{user_id, unbanned: true}` or **404** `No ban for that user_id`; `GET /api/admin/bans` → `{count, bans:[{user_id, reason, banned_by, banned_at}]}`.

### 12.2 The reserved identity

`server_owner` is the poster id for admin posts. Server entry MUST refuse any passport claiming it.

### 12.3 Invite pins

Private servers (`SERVER_TYPE=private`) require a live pin at server entry.

- A pin is exactly 8 characters from `[A-Za-z0-9]`.
- Kinds: `permanent` (creating a new one revokes the previous; at most one live) and `single_use` (one redemption, optional TTL).
- The plaintext is returned **once**, at creation. Only a hash is stored.
- A pin that already exists, even if revoked, MUST NOT be created again.
- Single-use redemption MUST be a single guarded update (`used_at IS NULL`) so two racers cannot both succeed.
- Failures all return **403** `Invalid invite pin`; the reason is logged only.

Routes (admin token): `POST /api/admin/invite-pin {kind, pin?, expires_in? (60..31536000)}` → `{pin_id, pin, kind, created_at, expires_at}`; `GET /api/admin/invite-pins?limit=1..500` → `{count, pins:[…metadata only…]}`; `POST /api/admin/invite-pin-revoke {pin_id}` → `{pin_id, revoked: true}` or **404** `No live pin with that pin_id`.

### 12.4 Other admin routes

- `GET /api/admin/updates/stats` → `{total_updates, with_media, without_media, categories:{name:count}}` counting **live** posts only.
- `GET /api/admin/reports?limit=1..500` → `{count, reports:[{update_id, reported_by, category, report, post:{user_id, nickname, media, text}}]}`, newest post first.
- `POST /api/admin/update` posts as `server_owner` with the same body as [§9.1](#91-posting-post-apiupdates-user-token). It MUST follow the same cache rules as any other post.
- `GET /api/admin/presence/count` → `{online: n}`. The reference accepts any valid user token here; see [§17](#17-open-decisions), D7.

---

## 13. Limits and rate limiting

### 13.1 Hard limits

| Limit | Value | Result |
|---|---|---|
| JSON body, general | 20,000 bytes | 413 `Request too large` |
| JSON body, `…/message` | 2,000,000 bytes | 413 |
| Body read time | 5 s | 408 |
| Recipients per message | 1,000 | 422 |
| Ack body | 100 ids | 422 |
| Presence query | 100 ids | 422 |
| Text (update, comment) | 10,000 chars | 422 |
| Live stream per user (if used) | about 1,000 entries | trimmed |
| WebSocket frame (user socket) | MUST be at least the message body limit | close |

A WebSocket frame cap smaller than the HTTP message cap makes the two transports inconsistent and MUST NOT be configured.

### 13.2 Rate-limit rules

Rule syntax: `count-minutes_count-minutes_…`. Tiers **escalate**: when a window's count is exhausted the limiter moves to the next tier and resets the counter; after the last tier it denies. The effective ceiling is the sum across tiers.

- A server MUST key limits by the **matched rule pattern**, not the concrete path (so `/api/check_comments/{update_id}` is one budget).
- Identifier: `user:<sub>` when a valid token is present, else `ip:<ip>:<sha256(user-agent)[:16]>`. `/api/auth/server-entry` MUST be keyed by IP alone.
- Denial: **429** `{"detail":"Too many requests"}` with a `Retry-After` header. Servers SHOULD NOT hold the connection open as a delay.
- A server MUST NOT trust `X-Forwarded-For` unless configured to; when trusted it MUST use only a hop the operator controls.

Reference rules:

| Path | Rule |
|---|---|
| `/` | `600-1_3000-5` |
| `/api/auth/server-entry` | `300-1_3000-5_10000-30` |
| `/api/auth/server-challenge` | `30-1_120-5_300-30` |
| `/api/admin/admin_login`, `/api/annotator_login` | `5-1_10-5_20-15` |
| `/api/annotator_refresh` | `10-1_30-5_50-15` |
| `/api/message` | `60-1_300-5_1000-30` |
| `/api/messages` | `60-1_200-5_500-30` |
| `/api/messages/ack`, `/api/presence` | `60-1_200-5` |
| `/api/updates`, `/api/delete_update`, `/api/delete_comment` | `10-1_30-5_60-15` |
| `/api/get_updates/{num}`, `…/hashtags/{hashtags}/{num}`, `…/user/{user_id}/{num}` | `30-1_100-5` |
| `/api/get_updates/category/{category}/{num}` | `10-1_100-5` |
| `/api/comment_to_post`, `/api/comment_to_comment` | `20-1_60-5_100-30` |
| `/api/check_comments/{update_id}`, `/api/check_update_progress`, `/api/mark_update_read`, `/api/notifications`, `/api/get_update` | `30-1_100-5` |
| `/api/admin/invite-pin` | `5-1_10-5_20-15` |
| `/api/admin/invite-pin-revoke` | `10-1_30-5_60-15` |
| `/api/federation/servers` | `20-1_100-5_300-30` |
| `/api/federation/link` | `10-1_60-5_200-30` |

Routes with no rule (media, `report-post`) MUST still be bounded by their own limiter or receive a rule. WebSocket routes are limited by admission control, not by this table.

---

## 14. Retention and expiry

| Data | Lifetime |
|---|---|
| Sign-in challenge | 60 s, single use |
| Message body and inbox rows | 7 days from delivery, or until acked by every recipient |
| Update and its children | `UPDATE_EXPIRATION` (default 604,800 s); **extended** by each comment and each annotation |
| Cached comments | With their update |
| Pending federation envelope | Until acked by the peer, or the retention bound in D4 |
| Invite pin | Until revoked, used (single-use), or `expires_at` |
| Media object | 7 days |
| Revoked `jti` | At least 30 days |

**Reads MUST filter `expires_at > now`.** A background sweeper only reclaims space; an expired but unswept row MUST never be served. The sweeper MUST also remove the cached comments and refresh affected feed buckets for rows it deletes.

---

## 15. Errors

HTTP errors are `{"detail": <string | list>}`.

Validation failure is **422** with a list of `{ "type", "loc", "msg" }` objects, where `loc` starts with `"body"` or `"query"`. The `type` strings are implementation-defined; clients MUST NOT depend on them.

Unhandled errors are **500** `{"detail":"Internal server error","request_id":"…"}`. Error bodies MUST NOT contain secrets, tokens, passports, phone numbers or OTPs.

| Status | Used for |
|---|---|
| 400 | Semantic input error (`reply_to is required`, bad bucket number, unknown category, bad pin format) |
| 401 | Missing, invalid, expired, revoked or wrong-type credentials; failed challenge; link rejected |
| 403 | Forbidden (banned, invalid passport, invalid pin, not the author, not an admin session, server full) |
| 404 | Unknown or expired resource (and foreign resources, to avoid leaking existence) |
| 408 / 413 / 415 | Body timeout / too large / wrong content type |
| 422 | Schema validation |
| 429 | Rate limited; includes `Retry-After` |
| 503 | Dependency unavailable (media storage) |

`GET /health/live` (no I/O) and `GET /health/ready` (database reachable, runtime ready; 200 or 503) are RECOMMENDED additions. They are not part of the NULL-KIB contract and MUST NOT change `GET /`.

---

## 16. Conformance

A server is **conformant** if it satisfies every MUST in this document. A conformance suite SHOULD be a black-box HTTP/WebSocket test run identically against each implementation. Minimum cases:

**Authentication**
- Valid, expired, tampered and wrong-subject passports; reserved id; banned id.
- Challenge works once; wrong answer burns it; expires at 60 s.
- Refresh rotates; reuse blocks the session; user refresh cannot mint annotator or admin tokens.
- A token of one type is rejected by every other type's routes.

**Messaging**
- One body, many recipients; ack by one keeps the body, ack by all removes it.
- Duplicate `messageId` adds no rows; a second sender reusing a `messageId` cannot overwrite a body.
- A message larger than 20 KB but under 2 MB is accepted on `/message`.
- Backlog flush then live push; reconnect replays unacked messages.
- Second connection displaces the first with close 1013.

**Federation**
- Link handshake accepts a good token and rejects a wrong token, wrong signature, mismatched coordinator key, and an unlisted server with the same response.
- Dial-back with `X-Federation-Sender` equal to the dialer's id succeeds; a mismatching header is refused.
- Frame with a mismatched `senderId` is dropped and the link survives.
- Kill the receiver mid-drain: no message is lost and none is duplicated for a recipient.
- Inbound delivery never forwards.

**Feed**
- Bucket arithmetic, fallback, `next_num` rounding, 400 vs 422.
- Post, delete, edit, annotate and admin-post each change the visible feed immediately.
- An expired post is never served, with or without a cache.
- Bounded cache under many distinct hashtag and user filters.

**Moderation**
- Ban stops an already-issued token on HTTP and WebSocket.
- Single-use pin admits exactly one of two racing entrants.

**Limits**
- Rate-limit denial is 429 with `Retry-After`, keyed per rule pattern.

---

## 17. Open decisions

These are places where the two implementations differ, or where both are incomplete. Each needs an owner decision, then a change to this document.

| ID | Question | Recommendation |
|---|---|---|
| **D1** | Where does the annotation queue live? The Python server uses a Redis stream (and also pushes a legacy `task_queue` job). The Elixir port has an in-memory queue that nothing consumes. | Define the queue as the database query `annotated = false AND expires_at > now ORDER BY seq`. Durable, no extra store. Serve it by SSE for compatibility and cursor polling as a simpler alternative. |
| **D2** | Must sessions and the `jti` blocklist survive restart? | Yes. Persist them (SQL table or an embedded KV). Otherwise a restart un-revokes logouts and breaks refresh. |
| **D3** | Do bans invalidate existing tokens? | Yes, at token verification, using a fast in-memory set loaded from the durable ban table. |
| **D4** | Federation acknowledgement. Current behaviour deletes the outbox row once a frame is written to the socket, which is at-most-once. | Add an `{"ack":"<nonce>"}` frame sent after the receiver persists. Delete the row only on ack. Replace the attempt cap with a time bound (for example 7 days) and backoff. |
| **D5** | Are unannotated posts visible in feeds? The README says no; neither implementation filters on `annotated`. | Decide the product rule, then implement it in both and in the cache invalidation. |
| **D6** | Should `POST /api/message` wait for the coordinator handshake? Today it can block for tens of seconds. | Return `queued: true` after the outbox write and run the handshake in the background. |
| **D7** | Should `/api/admin/presence/count` require an admin token? | Yes. |
| **D8** | `POST /api/auth/refresh` and `/api/auth/logout` exist in the Python README but are not routed in either implementation. | Either route them or delete the claim. |
| **D9** | Invite pin hash. Unsalted SHA-256 of an 8-character alphanumeric is brute-forceable from a database dump. | `HMAC-SHA256(server_secret, pin)`, same 64-hex column. Consume single-use pins after the challenge succeeds, not at entry. |
| **D10** | Single logical node. In-memory presence, limits and local pub/sub mean two processes behave as two servers. | State this explicitly, or move cross-node signalling to the database (`LISTEN/NOTIFY`). |
| **D11** | `ANNOTATIONS` environment flag semantics. Python treats any non-empty string, including `"0"` and `"off"`, as true. | Parse as a boolean in both. |
| **D12** | Message `message` field limit. The model allows 1,000,000,000 characters; the README says 10,000; the transport allows 2,000,000 bytes. | Treat the transport limit as the real limit and document it as such. |

---

## 18. Appendices

### A. Message types

| Range | Values |
|---|---|
| 0 to 2 | `exchange`, `message`, `media` |
| 3 to 8 | `ping`, `pong`, `join`, `leave`, `metadata`, `error` |
| 9 to 11 | `keys`, `read`, `received` |
| 12 to 16 | `polls`, `poll_vote`, `poll_close`, `pin`, `unpin` |
| 17 to 19 | `edit`, `delete`, `thread_reply` |
| 20 to 23 | `link_preview`, `location`, `contact_card`, `sticker` |
| 24 to 27 | `typing_start`, `typing_stop`, `reaction_add`, `reaction_remove` |
| 28 to 32 | `room_rename`, `room_avatar_update`, `user_mute`, `user_kick`, `user_ban` |
| 33 to 35 | `call_start`, `call_end`, `webrtc_signal` |
| 36 to 38 | `annotation`, `updates`, `voice_note` |

Type `0` (DH handshake envelopes) is retired by clients in favour of dh-drops; receivers SHOULD ignore it. The server treats all types identically and never inspects `message`.

### B. Categories

`politics government law news world local crime weather disaster business finance investing crypto markets startups economy real_estate jobs career technology gadgets ai software cybersecurity science space environment climate health medicine nutrition fitness wellness mental_health parenting relationships lifestyle education academic learning books languages study entertainment movies tv music art theater celebrity pop_culture sports football basketball soccer tennis motorsports esports gaming travel food cooking drinks fashion beauty home_garden diy automotive pets animals hobbies photography religion spirituality social community activism history`

### C. Safety flag names

Sexual: `sexual abuse or exploitation`, `non-consensual sexual content`, `sexual harassment`, `explicit pornography`, `sextortion / intimate image abuse`.

Hate: `racism and racial slurs`, `misogyny and sexism`, `homophobia and transphobia`, `antisemitism and Islamophobia`, `xenophobia and anti-immigrant hate`, `ableism`, `hate speech and dehumanizing rhetoric`, `white supremacist / supremacist ideology`, `caste-based discrimination`.

Violence: `graphic violence and gore`, `threats of violence`, `incitement to violence`, `terrorism and extremist propaganda`, `glorification of mass violence`, `animal cruelty`, `violent threats against individuals or groups`, `footage of executions or beheadings`.

Harassment: `bullying and cyberbullying`, `doxxing (publishing private information)`, `stalking and unwanted contact`, `coordinated harassment campaigns`, `targeted abuse and pile-ons`, `revenge porn / non-consensual sharing`, `threats and intimidation`, `impersonation used to harass`.

Self-harm: `suicide content and methods`, `self-injury imagery and instructions`, `eating disorder promotion (pro-ana/pro-mia)`, `dangerous challenges and risky acts`, `glorification of self-harm`, `instructions for self-harm`.

Misinformation: `disinformation and fake news`, `health misinformation (e.g., anti-vaccine falsehoods)`, `election misinformation`, `fraud and scams (phishing, financial scams)`, `impersonation and fake accounts`, `conspiracy theories causing harm`, `manipulated media / deepfakes`, `false crisis information`.

Illegal: `drug sales and drug manufacturing instructions`, `illegal weapons sales and trafficking`, `human trafficking`, `extremist recruitment`, `stolen goods and fraud`, `wildlife trafficking`, `counterfeit goods`, `illegal gambling operations`, `hacking/cracking instructions for wrongdoing`.

### D. Report categories

`sexual`, `hate`, `violence`, `harassment`, `self harm`, `misinformation`, `illegal`, `spam`.

### E. Content contexts

`endorsed`, `quoted`, `condemned`, `educational`, `fictional`, `descriptive`, `unclear`.

### F. Configuration that affects the wire

| Variable | Default | Effect |
|---|---|---|
| `SERVER_ID` | `server_2` | Identity in federation; MUST be unique |
| `SERVER_TYPE` | `public` | `private` requires invite pins |
| `SERVER_PUBLIC_URL` | unset | Advertised in `LinkResponse` and the peer list |
| `UPDATE_EXPIRATION` | `604800` | Update lifetime in seconds |
| `PRESENCE_TTL_SECONDS` | `20` | Connection lease |
| `WEBSOCKET_MAX_CONNECTIONS` | `1000` | Global user-socket cap (drop oldest) |
| `S2S_WS_IDLE_SECONDS` | `300` | Idle link closure |
| `LINK_TIMEOUT_SECONDS` / `LINK_DIAL_DEADLINE_SECONDS` | `10` / `8` | Handshake HTTP timeout / wait for the peer's dial |
| `MEDIA_*_MAX_BYTES`, `MEDIA_DAILY_QUOTA_BYTES`, `MEDIA_BACKOFF_MINUTES` | see [§11](#11-media) | Media limits |

Servers MUST refuse to start with a missing or weak signing secret (< 32 bytes), and MUST NOT ship defaults for any credential.

### G. Reading list inside the repositories

| Topic | Python | Elixir |
|---|---|---|
| Passport and tokens | `app/utility/auth.py` | `lib/null_server/auth.ex`, `crypto/jwt.ex` |
| Sign-in | `app/routes/authorisations.py` | `auth_controller.ex` |
| Messaging | `app/routes/message.py`, `database/message_store.py` | `messaging.ex`, `storage/messages.ex` |
| WebSocket | `app/routes/websocket.py` | `message_socket.ex`, `runtime/connections.ex` |
| Link handshake | `app/utility/link.py` | `federation/link.ex` |
| Link pool and relay | `utility/peers.py`, `utility/relay.py` | `federation/link_pool.ex`, `relay.ex` |
| Feed and cache | `routes/updates.py`, `utility/update_feed_cache.py` | `updates_controller.ex`, `storage/update_feed_cache.ex` |
| Media | `routes/media.py` | `media/store.ex`, `media/s3.ex` |
| Rate rules | `app/rules.py` | `rules.ex` |