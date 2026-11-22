# Security Policy

NULL KIB handles identity, session tokens and private-message relaying, so security reports are taken seriously.

## Supported versions

This project is pre-1.0. Only the `main` branch receives security fixes.

| Version | Supported |
|---|---|
| `main` | Yes |
| Older commits and tags | No |

## Reporting a vulnerability

**Please do not open a public issue for security problems.**

Report privately by either of these routes:

- GitHub: use **Security > Report a vulnerability** on this repository (private advisory).
- Email: `<security@your-domain>` (PGP key: `<fingerprint or link>`).

Include, where you can:

- A description of the issue and its impact.
- Steps or a proof of concept to reproduce it.
- The commit hash or version, and your configuration (`SERVER_TYPE`, proxy setup).
- Whether you intend to publish, and your preferred timeline.

### What to expect

| Step | Target |
|---|---|
| Acknowledgement | within 3 business days |
| Initial assessment and severity | within 10 business days |
| Fix or mitigation for high and critical issues | within 30 days where feasible |
| Public advisory | after a fix is available, coordinated with you |

This is a small project, so these are targets, not guarantees. If you do not hear back, please follow up.

### Disclosure

We ask for 90 days of coordinated disclosure, or until a fix is released, whichever is sooner. Reporters are credited in the advisory unless they ask not to be.

## Scope

**In scope**

- The Elixir server in this repository, including the JSON API and the `/admin` console.
- The wire protocol in `docs/protocol.md`.
- The Python reference implementation, though it is not intended for production use.

Examples of issues we want to hear about: authentication or passport bypass, challenge replay, token forgery or type confusion, ban or revocation bypass, admin console XSS/CSRF/session flaws, SSRF or signing flaws in the S3 presigner, rate-limit bypass, injection, information disclosure in logs or errors, and cache poisoning or stale-content bugs in the feed cache.

**Out of scope**

- Vulnerabilities in third-party dependencies with no demonstrated impact on this project (report upstream).
- The central Null Service, the client apps and any hosted instance you do not operate.
- Denial of service through raw traffic volume or resource exhaustion that requires large botnets.
- Issues that require a misconfiguration the documentation warns against (for example, `NULL_TRUST_PROXY=true` with no trusted proxy).
- Missing security headers on pages with no sensitive content, and self-XSS.
- Social engineering and physical attacks.

## Safe harbor

If you act in good faith, we will not pursue legal action over your research. Good faith means you test only against systems you own or have permission to test, avoid privacy violations and service disruption, do not access or modify other users' data beyond what is needed to demonstrate the issue, and give us reasonable time to fix it before disclosure.

---

## Security design summary

For reviewers, a short list of what the server relies on.

**Identity and sessions**

- Users enter with an Ed25519-signed passport from the Null Service, then prove key ownership by signing a one-time 32-byte challenge. Challenges expire in 60 seconds and are consumed atomically.
- Access, refresh and admin tokens are HS256 JWTs. Verifiers accept only HS256, require a numeric `exp`, and reject the wrong `type`.
- Refresh tokens are single use. Replaying a consumed token blocks the whole session.
- Bans are checked at sign-in and whenever an access token is verified, so a ban takes effect on the next request.
- Admin and annotator credentials are compared in constant time, and both comparisons always run.

**Data**

- Message bodies are treated as opaque ciphertext and are never inspected.
- Invite pins are stored hashed. The plaintext is shown once at creation.
- The server never handles media bytes. It issues short-lived presigned S3 URLs and verifies object sizes.

**Web surface**

- The API sends a locked-down CSP (`default-src 'none'`). The admin console has its own CSP with no third-party origins and no inline scripts.
- The admin session is an encrypted, signed, HttpOnly, SameSite=Lax cookie with CSRF protection on forms and the LiveView handshake.
- Logs are structured, never include request bodies, and redact bearer tokens, JWTs and URL credentials.

---

## Known security limitations

These are documented rather than hidden. Please factor them into your threat model.

1. **Sessions and the revocation list live in memory (ETS).** After a restart, a token revoked just before it becomes usable again until it expires. Access tokens last 24 hours.
2. **Invite pins use unsalted SHA-256** of an 8-character alphanumeric value. A database dump allows offline brute force. Treat database access as sufficient to recover pins. Migration to a keyed HMAC is planned.
3. **Single-node design.** Rate limits and caches are per process. Running several instances multiplies every limit.
4. **Rate limiting trusts `X-Forwarded-For` only if `NULL_TRUST_PROXY=true`.** Enabling it without a proxy that overwrites the header lets clients spoof their IP.
5. **JWT and SigV4 are implemented in-tree.** They have tests but no independent audit.
6. **Bans are permanent and ID-based.** A banned person can return with a new passport if the Null Service issues one.
7. **Feed content is public and plaintext by design.** Do not post anything sensitive to updates or comments.

---

## Deployment hardening checklist

- [ ] Generate fresh secrets: `JWE_SECRET` (32+ bytes), `PASSWORD_SALT`, `SECRET_KEY_BASE`, admin password (12+ bytes, ideally much longer).
- [ ] Never commit `.env`, `keys/` or any `*.pem`. Keep them `chmod 600`.
- [ ] Set a unique `SERVER_ID`.
- [ ] Terminate TLS in front of the server and set `NULL_SESSION_COOKIE_SECURE=true`.
- [ ] Leave `NULL_TRUST_PROXY=false` unless a trusted proxy overwrites `X-Forwarded-For`.
- [ ] Restrict `NULL_CORS_ORIGINS` to known origins if browsers call the API.
- [ ] Restrict network access to PostgreSQL. Require TLS (`?ssl=true`) when it is remote.
- [ ] Use a dedicated database role with the minimum privileges. Only `mix null.install` needs `CREATEDB`.
- [ ] Scope the S3 credentials to a single bucket, and set a lifecycle rule as a backstop for retention.
- [ ] Restrict access to `/admin` at the proxy (IP allow-list or VPN) where practical.
- [ ] Monitor `/health/ready` and the periodic capacity log line.
- [ ] Back up PostgreSQL and test restores.
- [ ] Subscribe to advisories for Elixir, Phoenix and your dependencies, and rebuild regularly.

## If you suspect a compromise

1. Rotate `JWE_SECRET`. This invalidates every access, refresh and admin token.
2. Rotate `SECRET_KEY_BASE` and the admin password.
3. Revoke leaked invite pins in the admin console and mint new ones.
4. Rotate S3 credentials.
5. Review logs for unusual sign-ins, bans, pin redemptions and media authorizations.
6. Contact us if the issue lies in this project's code.
