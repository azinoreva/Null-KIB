# Scripts

Helper scripts for the Null-App KIB system.

---

## auto_bot.py

An async load-testing and demo bot that creates multiple accounts, connects to the KIB server via SSE, and runs random chat, update, and contact-sharing loops.

### What it does

1. **Account creation** -- generates a random Nigerian phone number (`234XX...`) + password, calls the registration API, resolves the OTP (from Redis or `--otp`), and signs in.
2. **Contact sharing** -- periodically publishes a contact card (nickname, title, bio, public key) and sends the card URL to a target user or random peer.
3. **SSE streaming** -- opens a persistent Server-Sent Events connection at `/api/subscribe` and dispatches every inbound event to `dispatch_incoming`.
4. **Chat loop** -- pulls the REST inbox (`/api/messages`) and drains the SSE queue, replying randomly to incoming plaintext or encrypted messages.
5. **Updates loop** -- posts a random status update (occasionally with media), then pulls `/get_updates`, marks new updates read (sometimes likes), checks progress counters, and occasionally comments on them.
6. **Random pings** -- checks presence of known peers and sends a random greeting/question.

### Encryption modes

| Mode | Index | Description |
|------|-------|-------------|
| Legacy | all | Plaintext chat + updates + contact-card sharing |
| Main E2E | all | With `--target-public-key`: every bot DH-handshakes with `--target-user`, then ratchet-encrypted chat; symmetric keys are logged to `outbox.jsonl` |
| Bypass | bot 0 | Claims a pasted invite (`contact_key` / `symmetric_key` / optional `ratchet_state`) and sends an encrypted first message |
| Full DH | bots 1..N with `--handshake` | X25519 + Ed25519 key exchange, AES-GCM `oknull` confirmation, then XChaCha20-Poly1305 ratchet-encrypted chat |

### Usage

```bash
# 10 bots, run forever
python scripts/auto_bot.py

# 3 bots, run for 60 seconds
python scripts/auto_bot.py --bots 3 --run-for 60

# specific recipients and target
python scripts/auto_bot.py --bots 5 --recipients id1,id2 --target-user <id>

# every bot does an E2E DH handshake + encrypted chat with the main account
python scripts/auto_bot.py --target-user <main-id> --target-public-key <b64>

# bypass mode (bot 0 claims an invite from the app)
python scripts/auto_bot.py --bypass-json data/bypass_secret.json --run-for 60

# full DH handshake between bot pairs
python scripts/auto_bot.py --bots 4 --handshake --run-for 120
```

### CLI flags

| Flag | Default | Description |
|------|---------|-------------|
| `--base-url` | `http://127.0.0.1:5000` | API base URL |
| `--auth-base-url` | `http://127.0.0.1:8000` | Account/auth service base URL |
| `--redis-url` | `redis://localhost:6379` | Redis URL for OTP lookup |
| `--phone` | random | Phone number (used for bot 0 only) |
| `--password` | random | Password (used for bot 0 only) |
| `--otp` | auto | OTP pin (skips Redis lookup) |
| `--recipients` | -- | Comma-separated user IDs to message |
| `--target-user` | hardcoded UUID | User ID every bot sends its contact card to |
| `--target-public-key` | -- | Main account's Ed25519 public key (b64url). When set, every bot saves the main contact and repeatedly sends DH exchange requests to it until a session is established, then sends encrypted pings so the ratchet advances |
| `--main-connect-interval` | 60 | Seconds between main-account E2E connect/ping attempts |
| `--bots` | 10 | Number of accounts to spawn |
| `--data-dir` | `data` | Directory for logs and crypto state |
| `--chat-interval` | 10 | Seconds between chat actions |
| `--updates-interval` | 30 | Seconds between update posts |
| `--contact-interval` | 120 | Seconds between contact card shares |
| `--run-for` | 0 (forever) | Run for N seconds then exit |
| `--no-bypass` | false | Skip the invite-claim bypass on bot 0 |
| `--bypass-json` | -- | JSON file with pasted app secret |
| `--bypass-contact-key` | -- | contact_key for bypass mode |
| `--bypass-symmetric-key` | -- | symmetric_key (base64) for bypass |
| `--bypass-ratchet-state` | -- | Optional JSON file with pasted ratchet state |
| `--handshake` | false | Run real DH handshakes between bot pairs |

### Output files

All written under `--data-dir` (default `data/`):

| File | Format | Contents |
|------|--------|----------|
| `accounts.jsonl` | JSONL | One line per bot: phone, password, user_id, keys, tokens |
| `api.jsonl` | JSONL | Every API request/response logged with timestamp |
| `inbox.jsonl` | JSONL | Every SSE event received |
| `outbox.jsonl` | JSONL | Messages, updates, contact cards sent, plus `session` entries with the b64url symmetric key per peer |
| `crypto/botN/*.json` | JSON | Per-bot identity, contacts, sessions, ratchets, skipped keys |

---

## kib_crypto.py

Python port of Null-App's Dart chat crypto. Used by `auto_bot.py`.

### Primitives

| Primitive | Implementation |
|-----------|---------------|
| Base64 | URL-safe no-padding encode/decode (tolerant) |
| XChaCha20-Poly1305 | HChaCha20 + `cryptography` ChaCha20Poly1305 |
| HKDF-SHA256 | `NULL/v1/*` info strings for ratchet derivation |
| X25519 | ECDH key exchange |
| Ed25519 | Identity key signing / verification |
| AES-256-GCM | Sealed box for `oknull` confirmations |
| Symmetric ratchet | Double-chain (send/receive), skipped-key support |

### CryptoState

Manages per-bot state on disk (`identity.json`, `contacts.json`, `sessions.json`, `ratchets.json`, `skipped.json`). Provides:

- `ensure_identity()` -- generate or load Ed25519 key pair
- `save_contact()` -- persist a peer's public key and metadata
- `establish_ratchet()` -- derive fresh send/receive chains from a shared secret
- `get_ratchet()` / `set_ratchet()` -- read/write ratchet state
- `get_skipped()` / `set_skipped()` -- handle out-of-order messages

---

## create_root_user.py

One-shot script to generate the root user's encrypted auth token.

```bash
python scripts/create_root_user.py
```

Requires `ROOT_PASSWORD` in `.env` (6-15 characters). Outputs `user_id` + `encrypted_token` to stdout.

---

## create_server_keys.py

Generates an Ed25519 key pair and writes PEM files (`server_private_key.pem`, `server_public_key.pem`) to the current directory.

```bash
python scripts/create_server_keys.py
```
