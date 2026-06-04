import time
from app.utility.lua_script import Script as LUA_SCRIPT
from app.utility._redis import get_redis_client



# Function that helps get real ip address like x-forwarded-for header for users behind cloudflare or other cdn services can be added here in the future
def get_client_ip(request):
    x_forwarded_for = request.headers.get("x-forwarded-for")
    if x_forwarded_for:
        ip = x_forwarded_for.split(",")[0].strip()
    else:
        ip = request.client.host
    return ip

class Limiter:
    def __init__(self, redis=None):
        self.redis = redis
        self.script = None
        self.rule_cache = {}

    def _ensure_script(self):
        if self.script is not None:
            return

        if self.redis is None:
            self.redis = get_redis_client()

        self.script = self.redis.register_script(LUA_SCRIPT)

    def parse_rule(self, rule: str):
        if rule in self.rule_cache:
            return self.rule_cache[rule]

        parts = rule.split("_")
        flat = []

        for part in parts:
            count, minutes = part.split("-")
            flat.append(int(count))
            flat.append(int(minutes) * 60)

        self.rule_cache[rule] = flat
        return flat

    def get_identifier(self, request):
        user_id = getattr(request.state, "user_id", None)

        # 🔥 CRITICAL: don't trust user_id for sensitive endpoints
        if user_id and request.url.path not in ("/auth", "/register"):
            return f"user:{user_id}"

        ip = get_client_ip(request)
        ua = request.headers.get("user-agent", "")

        return f"ip:{ip}:{hash(ua)}"

    async def hit(self, rule: str, request, endpoint: str):
        rules = self.parse_rule(rule)
        identifier = self.get_identifier(request)

        base = f"rl:{endpoint}:{identifier}"

        keys = [
            f"{base}:s",
            f"{base}:c",
            f"{base}:r",
        ]

        self._ensure_script()

        now = int(time.time())
        max_stage = (len(rules) // 2) - 1

        result = await self.script(
            keys=keys,
            args=[now, max_stage] + rules
        )

        allowed = bool(result[0])
        stage = int(result[1])

        return allowed, stage
    
