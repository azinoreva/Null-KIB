import os
from typing import Annotated

from fastapi import APIRouter, Depends, Query, status

from app.utility.auth import require_jwe_auth
from app.utility.presence_cache import presence_cache

router = APIRouter(prefix="", tags=["presence"])

PRESENCE_TTL_SECONDS = int(os.getenv("PRESENCE_CACHE_TTL_SECONDS", "300"))


@router.post("/presence", status_code=status.HTTP_200_OK)
async def set_presence(
    user: dict = Depends(require_jwe_auth),
) -> dict:
    """\"I am present.\"

    Marks the authenticated user as present in the LMDB presence cache. The
    lease is refreshed on every call and expires after
    ``PRESENCE_CACHE_TTL_SECONDS`` (default 5 minutes).
    """
    user_id = user["sub"]
    await presence_cache.mark_present(user_id)
    return {
        "user_id": user_id,
        "present": True,
        "expires_in_seconds": PRESENCE_TTL_SECONDS,
    }


@router.get("/presence/online")
async def get_online(
    user_ids: Annotated[list[str] | None, Query()] = None,
    user: dict = Depends(require_jwe_auth),
) -> dict:
    """\"Are these people online?\"

    Takes a repeated ``user_ids`` query parameter and returns the subset that
    currently has a valid presence lease, e.g.
    ``GET /api/presence/online?user_ids=alice&user_ids=bob``.
    """
    requested = list(user_ids or [])
    online = await presence_cache.get_online(requested)
    return {"online": online}
