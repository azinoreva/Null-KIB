"""
Batched writes for POST /api/mark_update_read.

Requests push marks onto a Redis list. A single writer task drains it in
batches of BATCH_SIZE. It checks the queue on a backoff timer (2 -> 4 -> 8 -> 16
minutes) and wakes early when enqueue sees a full batch. A flush claims a batch
atomically, folds it per (update_id, user_id) and applies it in one transaction.
"""
import asyncio
import contextlib
import json
import time
from typing import Optional
from uuid import uuid4

from redis.asyncio import Redis
from sqlalchemy import bindparam, insert, select, tuple_
from sqlalchemy import update as sql_update
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.db import SessionLocal
from app.database.models import Update, UpdateView
from app.log import logger
from app.utility._redis import get_redis_client

BATCH_SIZE = 100
DELAY_MIN = 120
DELAY_MAX = 960
LEASE_SECONDS = 600
PENDING_KEY = "mark_read:pending"
PROCESSING_PREFIX = "mark_read:processing:"

ENQUEUE_LUA = """
for i = 1, #ARGV do
    redis.call('RPUSH', KEYS[1], ARGV[i])
end
return redis.call('LLEN', KEYS[1])
"""

CLAIM_LUA = """
local items = redis.call('LRANGE', KEYS[1], 0, tonumber(ARGV[1]) - 1)
if #items == 0 then
    return items
end
redis.call('LTRIM', KEYS[1], #items, -1)
for i = 1, #items do
    redis.call('RPUSH', KEYS[2], items[i])
end
return items
"""

REQUEUE_LUA = """
local items = redis.call('LRANGE', KEYS[2], 0, -1)
for i = #items, 1, -1 do
    redis.call('LPUSH', KEYS[1], items[i])
end
redis.call('DEL', KEYS[2])
return #items
"""

_wake = asyncio.Event()
_task: Optional[asyncio.Task] = None


async def enqueue_marks(redis: Redis, payloads: list[str]) -> None:
    depth = await redis.eval(ENQUEUE_LUA, 1, PENDING_KEY, *payloads)
    if depth >= BATCH_SIZE:
        _wake.set()


async def apply_batch(db: AsyncSession, events: list[dict]) -> None:
    """Apply marks in FIFO order as one transaction.

    Each event is one MarkUpdateRead: dislike beats like and unfollow beats
    follow within the event. Across events the vote and follow transitions are
    replayed in order against the stored state, so the counters match what
    sequential calls would have produced. Each (update_id, user_id) pair is
    written once.
    """
    if not events:
        return

    update_ids = sorted({e["update_id"] for e in events})
    # Lock the update rows first, in a fixed order. Every writer for a post
    # serialises here, so the view rows read below cannot change under us.
    counters: dict[str, dict[str, int]] = {}
    locked = await db.execute(
        select(Update.update_id, Update.views, Update.likes, Update.dislikes, Update.follows)
        .where(Update.update_id.in_(update_ids), Update.expires_at > int(time.time()))
        .order_by(Update.update_id)
        .with_for_update()
    )
    for row in locked.all():
        counters[row.update_id] = {
            "views": row.views,
            "likes": row.likes,
            "dislikes": row.dislikes,
            "follows": row.follows,
        }

    live = [e for e in events if e["update_id"] in counters]
    if not live:
        return

    pairs = list({(e["update_id"], e["user_id"]) for e in live})
    prior: dict[tuple[str, str], tuple[bool, bool]] = {}
    views = await db.execute(
        select(UpdateView.update_id, UpdateView.user_id, UpdateView.liked, UpdateView.disliked)
        .where(tuple_(UpdateView.update_id, UpdateView.user_id).in_(pairs))
    )
    for row in views.all():
        prior[(row.update_id, row.user_id)] = (row.liked, row.disliked)

    state: dict[tuple[str, str], tuple[bool, bool]] = {}
    for e in live:
        key = (e["update_id"], e["user_id"])
        c = counters[e["update_id"]]
        if key not in state:
            state[key] = prior.get(key, (False, False))
            if key not in prior:
                c["views"] += 1

        liked, disliked = state[key]
        if e["dislike"]:
            if not disliked:
                c["dislikes"] += 1
            if liked:
                c["likes"] = max(c["likes"] - 1, 0)
            liked, disliked = False, True
        elif e["like"]:
            if not liked:
                c["likes"] += 1
            if disliked:
                c["dislikes"] = max(c["dislikes"] - 1, 0)
            liked, disliked = True, False
        state[key] = (liked, disliked)

        if e["unfollow"]:
            c["follows"] = max(c["follows"] - 1, 0)
        elif e["follow"]:
            c["follows"] += 1

    new_views, changed_views = [], []
    for (update_id, user_id), (liked, disliked) in state.items():
        row = {"update_id": update_id, "user_id": user_id, "liked": liked, "disliked": disliked}
        if (update_id, user_id) not in prior:
            new_views.append(row)
        elif (liked, disliked) != prior[(update_id, user_id)]:
            changed_views.append(row)

    if new_views:
        await db.execute(insert(UpdateView.__table__), new_views)
    if changed_views:
        await db.execute(
            sql_update(UpdateView.__table__)
            .where(
                UpdateView.__table__.c.update_id == bindparam("b_update_id"),
                UpdateView.__table__.c.user_id == bindparam("b_user_id"),
            )
            .values(liked=bindparam("b_liked"), disliked=bindparam("b_disliked")),
            [
                {"b_update_id": r["update_id"], "b_user_id": r["user_id"],
                 "b_liked": r["liked"], "b_disliked": r["disliked"]}
                for r in changed_views
            ],
        )

    await db.execute(
        sql_update(Update.__table__)
        .where(Update.__table__.c.update_id == bindparam("b_update_id"))
        .values(
            views=bindparam("b_views"),
            likes=bindparam("b_likes"),
            dislikes=bindparam("b_dislikes"),
            follows=bindparam("b_follows"),
        ),
        [
            {
                "b_update_id": update_id,
                "b_views": c["views"],
                "b_likes": c["likes"],
                "b_dislikes": c["dislikes"],
                "b_follows": c["follows"],
            }
            for update_id, c in counters.items()
        ],
    )
    await db.commit()


async def _flush_once() -> int:
    redis = get_redis_client()
    key = f"{PROCESSING_PREFIX}{int(time.time())}:{uuid4().hex}"
    raw = await redis.eval(CLAIM_LUA, 2, PENDING_KEY, key, BATCH_SIZE)
    if not raw:
        return 0

    try:
        events = [json.loads(item) for item in raw]
        async with SessionLocal() as db:
            await apply_batch(db, events)
    except BaseException:
        await redis.eval(REQUEUE_LUA, 2, PENDING_KEY, key)
        raise

    await redis.delete(key)
    return len(raw)


async def _recover_stale() -> int:
    """Requeue batches a previous process claimed and never acknowledged.

    Live batches flush in seconds, so anything older than LEASE_SECONDS was
    orphaned by a crash. Oldest is requeued last so FIFO order is kept.
    """
    redis = get_redis_client()
    cutoff = int(time.time()) - LEASE_SECONDS
    stale: list[tuple[int, str]] = []
    async for raw_key in redis.scan_iter(match=f"{PROCESSING_PREFIX}*"):
        key = raw_key.decode() if isinstance(raw_key, bytes) else raw_key
        stamp = int(key[len(PROCESSING_PREFIX):].split(":", 1)[0])
        if stamp < cutoff:
            stale.append((stamp, key))

    for _, key in sorted(stale, reverse=True):
        await redis.eval(REQUEUE_LUA, 2, PENDING_KEY, key)
    return len(stale)


async def _writer_loop() -> None:
    delay = DELAY_MIN
    while True:
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(_wake.wait(), timeout=delay)
        _wake.clear()

        try:
            redis = get_redis_client()
            if await redis.llen(PENDING_KEY) < BATCH_SIZE:
                delay = min(delay * 2, DELAY_MAX)
                continue

            while await redis.llen(PENDING_KEY) >= BATCH_SIZE:
                if await _flush_once() == 0:
                    break
            delay = DELAY_MIN
        except Exception as exc:
            logger.warning("Mark-read writer error: %s", exc)


async def start_mark_read_writer() -> None:
    global _task
    recovered = await _recover_stale()
    if recovered:
        logger.info("Mark-read writer: requeued %s stale batches", recovered)
    _task = asyncio.create_task(_writer_loop())


async def stop_mark_read_writer() -> None:
    global _task
    if _task is not None:
        _task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await _task
        _task = None

    try:
        while await _flush_once():
            pass
    except Exception as exc:
        logger.warning("Mark-read writer drain failed: %s", exc)
