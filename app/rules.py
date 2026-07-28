rules = {
    # ── Auth ──────────────────────────────────────────────────────────
    "/api/auth/invite-user":              "10-1_20-5_30-15",
    "/api/auth/create-user":              "5-5_10-15",
    "/api/auth/sign-in":                  "5-1_10-5_20-15",
    "/api/auth/refresh":                  "10-1_30-5_50-15",
    "/api/auth/invitation_count":         "20-1_60-5",

    # ── Messaging ─────────────────────────────────────────────────────
    "/api/messages/buffer":               "30-1_100-5_200-30",
    "/api/presence/heartbeat":            "60-1_200-5",
    "/api/messages/inbox":                "30-1_100-5",
    "/api/presence/check":                "30-1_100-5",
    "/api/messages/queue/{recipient_id}": "30-1_100-5",
    "/api/messages":                      "20-1_60-5_100-30",
    "/api/delete":                        "20-1_60-5",
    "/api/updates":                       "20-1_60-5_100-30",

    # ── Account ───────────────────────────────────────────────────────
    "/api/account/change-password":                "3-5_5-20",
    "/api/account/password-change-alert/{user_id}": "20-1_60-5",

    # ── Servers ───────────────────────────────────────────────────────
    "/api/servers":                       "30-1_100-5",

    # ── App ───────────────────────────────────────────────────────────
    "/api/app/expo-notification-token":   "1-1_1-5_1-20",
}
