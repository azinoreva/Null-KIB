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
`Limiter.get_identifier` keys on `user:{sub}` when the middleware could
signature-verify the request's bearer token (see RateLimitMiddleware), and on
`ip:{ip}:{ua}` otherwise. So:

  * Per-user keyed   - the limit is per account. Abuse from one account cannot
                        lock out another, so these can be generous.
  * IP+UA keyed      - everyone behind one NAT shares the budget. Keep these
                        generous for read traffic, and tight for anything that
                        checks a credential or mints a capability.

Entries are matched by exact path first, then by anchored regex, so `{param}`
segments are written as `{name}`. Patterns are mutually exclusive, but the more
specific ones are still listed first for readability.

Note on the media patterns: `/api/{object_id}` matches ANY single-segment path
under /api that has no exact rule, so any future single-segment route without
its own entry inherits the media budget. Fine for now, but give new routes
their own exact entry.
"""

rules = {
    # ── Health ────────────────────────────────────────────────────────
    # Hit by load balancers and orchestrators, often every few seconds from
    # several probes at once. Bounded, but far above probe rate.
    "/":                                                    "600-1_3000-5",

    # ── Credentials: unauthenticated, IP+UA keyed ────────────────────
    # The tightest rules in this file. Both are reachable without a token,
    # so the limiter is the only thing between an attacker and a
    # passport-stuffing or challenge-guessing loop.
    "/api/auth/server-entry":                               "300-1_3000-5_10000-30",
    "/api/auth/server-challenge":                           "30-1_120-5_300-30",

    # ── Messaging: per-user keyed ────────────────────────────────────
    # The hot path. Generous by design: a busy client legitimately sends in
    # bursts.
    "/api/message":                                         "60-1_300-5_1000-30",
    # Download is a pure read (rows survive until ack); ack deletes by
    # messageId, so a client that loses a batch re-polls and re-acks.
    "/api/messages":                                        "60-1_200-5_500-30",
    "/api/messages/ack":                                    "60-1_200-5",

    # ── Updates feed: per-user keyed ─────────────────────────────────
    "/api/updates":                                         "10-1_30-5_60-15",
    # Destructive, but it only ever removes the caller's own post, so it
    # cannot lock anyone else out; still tighter than posting.
    "/api/delete_update":                                   "10-1_30-5_60-15",
    "/api/get_updates/{num}":                               "30-1_100-5",
    "/api/get_updates/category/{category}/{num}":           "10-1_100-5",
    "/api/get_updates/hashtags/{hashtags}/{num}":           "30-1_100-5",
    "/api/get_updates/user/{user_id}/{num}":                "30-1_100-5",
    "/api/get_update/{update_id}":                          "30-1_100-5",
    "/api/check_comments/{update_id}":                      "30-1_100-5",
    "/api/check_update_progress":                           "30-1_100-5",
    "/api/mark_update_read":                                "30-1_100-5",
    "/api/comment_to_post":                                 "20-1_60-5_100-30",
    "/api/comment_to_comment":                              "20-1_60-5_100-30",
    "/api/delete_comment":                                  "10-1_30-5_60-15",
    "/api/report-post":                                     "10-1_30-5_60-15",
    "/api/notifications":                                   "30-1_100-5",

    # ── Contacts and key exchange: per-user keyed ────────────────────
    # check_contact pops the inbox, so clients may re-poll quickly.
    "/api/drop_contact":                                    "20-1_60-5",
    "/api/check_contact":                                   "60-1_200-5",

    # ── Media: per-user keyed ───────────────────────────────────────
    # These only mint S3 capabilities; the bytes move through object storage
    # directly, so the backend cost is small and these can be roomy.
    "/api/authorizations":                                  "30-1_100-5",
    "/api/{object_id}/download":                            "30-1_100-5",
    "/api/{object_id}":                                     "30-1_100-5",

    # ── Admin: admin-token keyed ─────────────────────────────────────
    # Every admin route demands an admin access token, so these budgets are
    # per admin console. Login is IP+UA keyed and tight: it is the only
    # admin surface reachable without a token.
    "/api/admin/admin_login":                               "5-1_10-5_20-15",
    "/api/admin/admin_refresh":                             "10-1_30-5",
    "/api/admin/updates/stats":                             "30-1_100-5",
    "/api/admin/reports":                                   "30-1_100-5",
    "/api/admin/update":                                    "10-1_30-5_60-15",
    "/api/admin/ban":                                       "10-1_30-5",
    "/api/admin/unban":                                     "10-1_30-5",
    "/api/admin/bans":                                      "30-1_100-5",
    # Minting an invite pin is like signing an invitation: tightly bounded.
    "/api/admin/invite-pin":                                "5-1_10-5_20-15",
    "/api/admin/invite-pins":                               "30-1_100-5",
    "/api/admin/invite-pin-revoke":                         "10-1_30-5_60-15",

    # Prescence check
    "/api/presence/online":                                  "1-5_3-10_4_15"
}
