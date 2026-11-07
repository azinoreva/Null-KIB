"""
Per-endpoint rate limits, enforced by `RateLimitMiddleware` against Redis.

Rule format: `count-minutes_count-minutes_...`, one tier per underscore.
Tiers are *escalating windows*, not decreasing ones. The Lua script starts on
tier 0; when the current window's count is exhausted it moves to the next tier,
resets the counter and carries on. Only once the last tier is exhausted does it
deny (with the middleware's 1.5s-per-stage backoff, capped at 6s).

So `5-1_10-5_20-15` means: 5 in a rolling 1-minute window; on overflow you drop
to 10 per 5 minutes; on overflow 20 per 15 minutes; after that, denied. The
effective ceiling is the sum across tiers, not the largest single number.

Keying, which decides how much headroom each rule needs
------------------------------------------------------
`Limiter.get_identifier` keys on `user:{sub}` when a JWT/annotator dependency
set `request.state.user_id`, and on `ip:{ip}:{ua}` for everything else. So:

  * Per-user keyed   - the limit is per account. Abuse from one account cannot
                       lock out another, so these can be generous.
  * IP+UA keyed      - everyone behind one NAT shares the budget. Keep these
                       generous for read traffic, and tight for anything that
                       checks a credential, sends an email/SMS, or mints a key.

Entries are matched by exact path first, then by anchored regex, so `{param}`
segments are written as `{name}`. Patterns are mutually exclusive, but the more
specific ones are still listed first for readability.

WebSocket routes are absent on purpose: `RateLimitMiddleware` returns early for
non-HTTP scopes. `/api/messages/ws` carries its own Redis admission control in
`routes/websocket.py`; `/api/federation/ws` is bounded by a 10s handshake
timeout instead.
"""

rules = {
    # ── Health ────────────────────────────────────────────────────────
    # Hit by load balancers and orchestrators, often every few seconds from
    # several probes at once. Bounded, but far above probe rate.
    "/":                                                    "600-1_3000-5",

    # ── Credentials: unauthenticated, IP+UA keyed ────────────────────
    # The tightest rules in this file. All of these are reachable without a
    # token, so the limiter is the only thing between an attacker and a
    # credential-stuffling or OTP-flood loop.
    "/api/sign-in":                                         "5-1_10-5_20-15",
    "/api/create-user":                                     "3-1_8-5_15-15",
    # Sends an OTP to an address the caller chooses, so cost is outbound mail
    # per request, not per account.
    "/api/create-new-user-preprocess":                      "3-1_5-5_10-30",
    # Consumes that OTP; MAX_OTP_ATTEMPTS already caps guesses, this caps
    # how fast a phone number can be walked.
    "/api/create-new-user-postprocess":                     "5-1_10-5_20-15",
    "/api/forgot_password":                                 "3-1_5-5_10-30",
    "/api/get-details":                                     "10-1_20-5",
    "/api/refresh":                                         "10-1_30-5_50-15",
    # Server-entry passport checks run before identity is trusted. Keep a generous
    # per-IP budget so shared networks retain room for legitimate sign-ins.
    "/api/auth/server-entry":                            "300-1_3000-5_10000-30",
    # Plaintext `==` against env credentials, with no lockout of its own.
    "/api/admin/admin_login":                               "5-1_10-5_20-15",
    "/api/annotator_login":                                 "5-1_10-5_20-15",
    "/api/annotator_refresh":                               "10-1_30-5_50-15",

    # ── Device credentials ────────────────────────────────────────────
    # Unauthenticated by design: the signed credential is the credential. Each
    # request does an Ed25519 verify plus a canonicalise-and-hash, so these are
    # CPU-bound rather than I/O-bound. Generous enough that a fleet of devices
    # re-registering after an outage does not lock itself out.
    "/api/auth/challenge":                                  "30-1_120-5_300-30",
    "/api/auth/verify":                                     "30-1_120-5_300-30",

    # ── Server registration: unauthenticated, IP+UA keyed ─────────────
    "/api/register-server-pre":                             "3-1_5-5_10-30",
    "/api/register-server-post":                            "5-1_10-5_20-15",
    "/api/servers/{server_id}/media-url/otp":               "3-1_5-5_10-30",
    "/api/servers/{server_id}/media-url":                   "5-1_10-5_20-15",

    # ── Messaging: per-user keyed ────────────────────────────────────
    # The hot path. Generous by design: a busy client legitimately sends in
    # bursts, and the escalation to a per-peer websocket already exists to keep
    # inter-server traffic off HTTP.
    "/api/message":                                         "60-1_300-5_1000-30",
    # Pull is polled by clients, so it has to absorb every device on a
    # reconnect storm.
    "/api/messages":                                        "60-1_200-5_500-30",
    "/api/messages/ack":                                    "60-1_200-5",
    "/api/presence":                                        "60-1_200-5",

    # ── Updates feed: per-user keyed ─────────────────────────────────
    "/api/updates":                                         "10-1_30-5_60-15",
    # Destructive, but it only ever removes the caller's own post, so it
    # cannot lock anyone else out; still tighter than posting.
    "/api/delete_update":                                   "10-1_30-5_60-15",
    "/api/get_updates":                                     "30-1_100-5",
    "/api/check_comments":                                  "30-1_100-5",
    "/api/check_update_progress":                           "30-1_100-5",
    "/api/mark_update_read":                                "30-1_100-5",
    "/api/comment_to_post":                                 "20-1_60-5_100-30",
    "/api/comment_to_comment":                              "20-1_60-5_100-30",
    # Long-lived SSE. The limit here is really a connection-flood guard, so it
    # counts stream opens rather than message volume.
    "/api/updates/subscribe":                               "10-1_30-5",
    # Annotator-authenticated, high volume by nature.
    "/api/annotation":                                      "60-1_300-5",
    "/api/updates/ack":                                     "30-1_100-5",

    # ── Contacts and key exchange: per-user keyed ────────────────────
    # The `check_*` pair is polled; the rest are one-shot card drops.
    "/api/connections/send_contact":                        "20-1_60-5",
    "/api/connections/send_contact_rebound":                "20-1_60-5",
    "/api/connections/get_contact":                         "30-1_100-5",
    "/api/connections/drop_contact":                        "20-1_60-5",
    "/api/connections/check_contact":                       "60-1_200-5",
    "/api/connections/dh-drop":                             "20-1_60-5",
    "/api/connections/clear_dh_inbox":                      "20-1_60-5",
    "/api/connections/check_dh_drops":                      "60-1_200-5",

    # ── Servers directory: per-user keyed ───────────────────────────
    "/api/servers":                                         "30-1_100-5",
    "/api/exchange-servers":                                "20-1_60-5",
    "/api/add-servers":                                     "20-1_60-5",
    "/api/invite-user":                                     "10-1_20-5_30-15",
    "/api/invitation_count":                                "30-1_100-5",

    # ── Account: per-user keyed, tight because they are sensitive ───
    # Changing a phone number or password is a takeover primitive, so these
    # stay close to the credential rules even though they are authenticated.
    "/api/account/change-password":                         "5-1_10-5_20-15",
    "/api/account/edit-phone":                              "5-1_10-5_20-15",
    "/api/account/push-notification-token":                 "20-1_60-5",
    # Fans out to FCM on every call, so it is the most expensive read-side
    # endpoint per request.
    "/api/account/send_push_notification":                  "30-1_100-5",

    # ── Media: per-user keyed ───────────────────────────────────────
    # Both only mint a signed URL; the bytes move through object storage
    # directly, so the backend cost is small and these can be roomy.
    "/api/send-media":                                      "30-1_100-5",
    "/api/receive_media":                                   "30-1_100-5",

    # ── Admin: per-user keyed ───────────────────────────────────────
    "/api/admin/presence/count":                            "30-1_100-5",
    "/api/get_update":                                      "30-1_100-5",
    # Minting an invite pin is like signing an invitation: tightly bounded.
    "/api/admin/invite-pin":                                "5-1_10-5_20-15",
    "/api/admin/invite-pins":                               "30-1_100-5",
    "/api/admin/invite-pin-revoke":                         "10-1_30-5_60-15",

    # ── Server-to-server federation ────────────────────────────────────
    # Public directory, unauthenticated, so IP+UA keyed and shared across
    # everyone behind one NAT. Deliberately not a fetch trigger:
    # `peers.refresh_directory` is the only thing that reaches the directory,
    # so hammering this route cannot amplify into outbound traffic.
    "/api/federation/servers":                              "20-1_100-5_300-30",
    # Inbound envelopes. The ceiling sits far above the 5-per-minute
    # websocket-escalation threshold, so the transport upgrade is what carries
    # the volume and this limit is only a backstop. Note it is IP+UA keyed,
    # which is wrong for peers behind shared NAT; the Ed25519 verification in
    # `federation_crypto.verify_envelope` is the real gate.
    "/api/federation/messages":                             "600-1_3000-5_10000-30",
}
