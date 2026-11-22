# NULL KIB Server

A community server for the NULL network, implemented in **Elixir/Phoenix** with **PostgreSQL**.

A KIB server does four things:

1. Admits users who hold a valid **passport** issued by the central Null Service.
2. Stores and relays **end-to-end encrypted messages** it cannot read.
3. Hosts a **public, short-lived feed** of plaintext posts with comments.
4. Brokers **S3-compatible upload and download capabilities** for media. It never touches file bytes.

This repository contains the Elixir server and the wire protocol it implements. A Python (FastAPI) reference implementation is included under `python/` for comparison.

> **Status: pre-1.0.** The protocol is a draft and the server is under active development. See [Known limitations](#known-limitations) before deploying.

---

## Why this exists

- **Servers are untrusted relays for private content.** Message bodies are opaque ciphertext.
- **Identity is attested centrally and enforced locally** through passports, bans and invite pins.
- **Cheap to self-host.** One process, one PostgreSQL database, optional object storage. No Redis.
- **At-least-once delivery.** Messages are persisted before the server responds. Clients deduplicate.

The server keeps ephemeral coordination state (sign-in challenges, sessions, rate limits) in **ETS**, and the public feed cache and comments in an embedded **CubDB** store. Durable data lives in PostgreSQL.

---

## Architecture

```
Phoenix (Bandit)
  |- JSON API            /api/...
  |- Admin console       /admin   (LiveView, cookie session)
  |- ETS                 challenges, sessions, revocations, ban cache, rate limits
  |- CubDB               feed bucket cache, comment lists
  |- PostgreSQL (Ecto)   messages, updates, bans, invite pins, media accounting
  `- S3 (presigned)      media upload/download/delete capabilities
```

Supervision, in short:

```
NullServer.Supervisor (rest_for_one)
 |- Repo
 |- PubSub
 |- Runtime.Supervisor    ETS tables, rate limiter, ephemeral state, feed cache
 |- Workers.Supervisor    sweeper, media verifier
 `- Endpoint
```

A crashing worker restarts alone. If PostgreSQL or the ETS owner dies, everything after it restarts.

---

## Quick start

Requirements: Elixir 1.15+ / OTP 26+, PostgreSQL 14+.

```bash
cd elixir
mix deps.get
mix null.gen_keys            # writes the server's Ed25519 key pair to keys/
cp .env.example .env         # then edit it (see below)
mix null.install             # creates the database and loads the schema
mix phx.server
curl localhost:8000/health/ready
```

Before the first run you must set, at minimum:

| Variable | Requirement |
|---|---|
| `JWE_SECRET` | 32+ random bytes. Signs access, refresh and admin tokens |
| `PASSWORD_SALT` | 16+ random bytes |
| `DATABASE_URL` | PostgreSQL URL |
| `NULL_SERVICE_PUBLIC_KEY` | Base64 of the Null Service Ed25519 public key PEM (or place the PEM in `keys/null_service_public_key.pem`) |
| `SECRET_KEY_BASE` | Required in production. Signs the admin session cookie |

Generate secrets with:

```bash
openssl rand -base64 48
```

The server refuses to start on missing or weak configuration. Admin login is disabled unless `ADMIN_USERNAME` and `ADMIN_PASSWORD` (12+ bytes) are set.

### Database

`mix null.install` creates the database if it is missing and loads the frozen schema from `priv/schema/null_kib.sql`. If the database already exists, it only **verifies** it against `priv/schema/null_kib.manifest.json` and never alters it. The server runs no migrations at startup.

### Configuration

Every option is documented in `.env.example`. Common ones:

| Variable | Default | Purpose |
|---|---|---|
| `SERVER_ID` | `server_2` | This server's identity. **Set a unique value** |
| `SERVER_TYPE` | `public` | `private` requires an invite pin at sign-in |
| `UPDATE_EXPIRATION` | `604800` | Post lifetime in seconds |
| `NULL_MAX_USERS` | `0` | Cap on admitted users (0 = unlimited) |
| `NULL_RATE_LIMIT` | `on` | Enable rate limiting |
| `NULL_TRUST_PROXY` | `false` | Trust `X-Forwarded-For`. See [SECURITY.md](SECURITY.md) |
| `S3_*` | unset | Media storage. Media routes return 503 when unset |

---

## Protocol

The wire contract is in [`docs/protocol.md`](docs/protocol.md). It covers authentication, messaging, the public feed, annotation, media, moderation, limits and conformance tests. If the server and the document disagree, that is a bug in one of them. Open an issue.

Authentication in brief:

1. `POST /api/auth/server-entry` with a passport. The server verifies it and returns a 32-byte challenge.
2. `POST /api/auth/server-challenge` with the challenge signed by the user's Ed25519 key. The server returns access and refresh tokens.

---

## Admin console

A LiveView console is served at `/admin`. It covers overview stats, the moderation queue, bans, official posts, invite pins and post history. Sessions use an encrypted, HttpOnly, SameSite=Lax cookie, and the console ships its own CSP with self-hosted assets only. Set `NULL_SESSION_COOKIE_SECURE=true` when serving over HTTPS.

---

## Development

```bash
mix format --check-formatted
mix test        # needs a PostgreSQL database that already has the schema
```

Point the tests at a database with `TEST_DATABASE_URL`. The test helper boots the app and uses the Ecto SQL sandbox. It does not create or migrate the database.

---

## Deployment

```bash
MIX_ENV=prod mix deps.get --only prod
MIX_ENV=prod mix release
```

- Provision the schema with `mix null.install` before the first start.
- Put TLS in front (Caddy or nginx).
- Keep `NULL_TRUST_PROXY=false` unless every request passes through a proxy you control that overwrites `X-Forwarded-For`.
- Set `SECRET_KEY_BASE` so admin sessions survive restarts.
- Back up PostgreSQL and keep `keys/` and the env file private (`chmod 600`).

See [SECURITY.md](SECURITY.md) for the full hardening checklist.

---

## Known limitations

These are deliberate or not-yet-resolved. They are tracked in the protocol's open decisions.

- **Sessions and revocations are in memory.** A restart signs everyone out and clears the token blocklist, so a token revoked shortly before a restart can work again until it expires. Messages, posts, bans and media accounting are durable and unaffected.
- **Single logical node.** Rate limits, presence and caches are per-process. Two instances behave as two separate servers.
- **Annotation is external.** New posts emit `pg_notify('symbiote_update_created', update_id)`. An annotator worker must `LISTEN`, fetch the post, annotate it, and rescan unannotated rows on startup. No annotator ships in this repository.
- **Unannotated posts are currently visible in feeds.** Whether they should be is an open product decision.
- **Bans are permanent.** The schema has no expiry column.
- **Invite pins are stored as unsalted SHA-256.** An HMAC-based scheme is planned.
- **JWT and SigV4 are implemented in-tree.** They are covered by tests but have not had an external audit.
- **Pre-1.0 dependencies.** Elixact is 0.1.x, so expect API churn.

---

## Repository layout

```
elixir/     the server (this is what you deploy)
python/     reference implementation (FastAPI), kept for comparison
docs/       protocol.md, design notes
```

---

## Contributing

Issues and pull requests are welcome. Please run `mix format` and `mix test` first, and keep changes to wire behaviour in step with `docs/protocol.md`. Report security issues privately as described in [SECURITY.md](SECURITY.md), not in public issues.

## License

Released under the **<LICENSE NAME>** license. See [LICENSE](LICENSE).
