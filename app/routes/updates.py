import os
import json
from typing import AsyncGenerator
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import StreamingResponse
from redis.asyncio import Redis
from redis.exceptions import ResponseError

from app.utility.auth import require_jwe_auth, require_annotator_auth
from app.utility._redis import get_redis_client
from app.models.updates import (
    updatesModel,
    RequestUpdates,
    MarkUpdateRead,
    CommentResponse,
    AllComments,
    Comment,
    UpdatesResponse,
    UpdateProgress,
    SentAnnotations,
    AcknowledgeUpdate,
)

router = APIRouter(prefix="", tags=["messages"])

# Default to 7 days if the env var isn't set, instead of crashing on import.
expiration = int(os.getenv("UPDATE_EXPIRATION", str(60 * 60 * 24 * 7)))

# How long a comment "extends" a post's life for, and the redis key prefixes
# used throughout this module.
UPDATE_KEY = "update:{update_id}"
ALL_UPDATES_KEY = "updates:all"
CATEGORY_KEY = "updates:{category}"
HASHTAG_KEY = "updates:hashtag:{hashtag}"
USER_KEY = "updates:user:{user_id}"
COMMENTS_KEY = "comments:{update_id}"
COMMENT_KEY = "comment:{comment_id}"
PROGRESS_KEY = "progress:{update_id}"
VIEWED_KEY = "viewed:{update_id}:{user_id}"
ANNOTATOR_STREAM_KEY = "updates:annotator"
ANNOTATOR_GROUP = "annotators"


@router.post("/updates", response_model=UpdatesResponse)
async def write_user_updates(
    updates: updatesModel,
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client),
):
    """
    Write user updates to the server for later retrieval.
    """
    user_id = user.get("sub")
    update_id = str(uuid4())
    data = updates.dict()

    # Save the update body.
    pipe = redis.pipeline()
    pipe.set(UPDATE_KEY.format(update_id=update_id), json.dumps(data), ex=expiration)
    pipe.xadd(ANNOTATOR_STREAM_KEY, {"update_id": update_id})
    await pipe.execute()

   
    return UpdatesResponse(
        update_id=update_id,
        user_id=user_id,
        nickname=data["nickname"],
        text=data["text"],
        expires=expiration,
        media=data["media"] if data["media"] else None,
        annotated=False
    )


async def _ensure_annotator_group(redis: Redis) -> None:
    try:
        await redis.xgroup_create(
            ANNOTATOR_STREAM_KEY,
            ANNOTATOR_GROUP,
            id="0-0",
            mkstream=True,
        )
    except ResponseError as exc:
        if "BUSYGROUP" not in str(exc):
            raise


@router.get("/updates/subscribe")
async def subscribe_updates(
    request: Request,
    annotator: dict = Depends(require_annotator_auth),
    redis: Redis = Depends(get_redis_client),
):
    await _ensure_annotator_group(redis)
    consumer = annotator["sub"]

    async def event_generator() -> AsyncGenerator[str, None]:
        pending_cursor = "0-0"
        while not await request.is_disconnected():
            if pending_cursor != ">":
                pending = await redis.xreadgroup(
                    ANNOTATOR_GROUP,
                    consumer,
                    {ANNOTATOR_STREAM_KEY: pending_cursor},
                    count=20,
                )
                entries = pending
                pending_cursor = ">"
            else:
                entries = await redis.xreadgroup(
                    ANNOTATOR_GROUP,
                    consumer,
                    {ANNOTATOR_STREAM_KEY: ">"},
                    count=20,
                    block=15000,
                )
            if not entries:
                yield ": keepalive\n\n"
                continue

            for _, stream_entries in entries:
                for stream_id, fields in stream_entries:
                    update_id = fields["update_id"]
                    raw = await redis.get(UPDATE_KEY.format(update_id=update_id))
                    if raw is None:
                        await redis.xack(ANNOTATOR_STREAM_KEY, ANNOTATOR_GROUP, stream_id)
                        await redis.xdel(ANNOTATOR_STREAM_KEY, stream_id)
                        continue

                    payload = json.loads(raw)
                    payload["update_id"] = update_id
                    yield (
                        f"id: {stream_id}\n"
                        f"event: update\n"
                        f"data: {json.dumps(payload)}\n\n"
                    )

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.post("/updates/ack")
async def acknowledge_update(
    payload: AcknowledgeUpdate,
    annotator: dict = Depends(require_annotator_auth),
    redis: Redis = Depends(get_redis_client),
):
    stream_entries = await redis.xrange(ANNOTATOR_STREAM_KEY, min="-", max="+")
    stream_id = next(
        (
            entry_id
            for entry_id, fields in stream_entries
            if fields.get("update_id") == payload.update_id
        ),
        None,
    )
    if stream_id is None:
        return {"acknowledged": False}

    await redis.xack(ANNOTATOR_STREAM_KEY, ANNOTATOR_GROUP, stream_id)
    await redis.xdel(ANNOTATOR_STREAM_KEY, stream_id)
    return {"acknowledged": True, "update_id": payload.update_id}

@router.post("/annotation")
async def add_annotations(
    payload: SentAnnotations,
    annotator: dict= Depends(require_annotator_auth),
    redis: Redis=Depends(get_redis_client)
):
    # Check for the update_id
    # Pull it out_edit it and return it back

    update = await redis.get(UPDATE_KEY.format(update_id=payload.update_id))
    if update is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND,
                            detail="Update not found or expired")
    doc_raw = json.loads(update)

    # Edit the category and the annotations.
    doc_raw["category"] = payload.category.value
    edited_doc = {
        **doc_raw,
        "annotated": True,
        "annotations": [a.model_dump() for a in payload.annotations],
        "safety": payload.safety.model_dump(),
    }
    pipe = redis.pipeline()
    pipe.delete(UPDATE_KEY.format(update_id=payload.update_id))
    pipe.set(UPDATE_KEY.format(update_id=payload.update_id), json.dumps(edited_doc), ex=expiration)
    pipe.rpush(ALL_UPDATES_KEY, payload.update_id)
    pipe.rpush(CATEGORY_KEY.format(category=payload.category.value), payload.update_id)

    # Index it under its hashtag.
    pipe.rpush(HASHTAG_KEY.format(hashtag=doc_raw["hashtag"]), payload.update_id)

    # Track it against the author so it can be looked up by user id.
    pipe.sadd(USER_KEY.format(user_id=payload.user_id), payload.update_id)

    # Seed a progress counter so /check_update_progress always has something to read.
    pipe.hset(
        PROGRESS_KEY.format(update_id=payload.update_id),
        mapping={"views": 0, "likes": 0, "follows": 0, "dislikes": 0},
    )
    pipe.expire(PROGRESS_KEY.format(update_id=payload.update_id), expiration)

    await pipe.execute()

    return {"message": "Updated"}



@router.post("/get_updates")
async def get_updates(
    request: RequestUpdates,
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client),
):
    updates = []
    before = request.before if request.before else 0
    limit = request.limit if request.limit else 20
    # lrange's second arg is an absolute stop index, not a page size, so
    # convert (before, limit) into (start, stop).
    stop = before + limit - 1

    async def _fetch(update_ids):
        results = []
        for update_id in update_ids:
            raw = await redis.get(UPDATE_KEY.format(update_id=update_id))
            if raw is None:
                # The update expired/was deleted but the index still points to it.
                continue
            doc = json.loads(raw)
            doc["update_id"] = update_id
            results.append(doc)
        return results

    if request.category:
        ids = await redis.lrange(CATEGORY_KEY.format(category=request.category), before, stop)
        updates.extend(await _fetch(ids))

    elif request.categories:
        # Several categories were selected in the user's feed preferences. Walk
        # the global index so ordering and offset pagination stay consistent
        # across the merged set, then keep only the matching docs.
        wanted = {c.value for c in request.categories}
        all_ids = await redis.lrange(ALL_UPDATES_KEY, 0, -1)
        docs = await _fetch(all_ids)
        matched = [doc for doc in docs if doc.get("category") in wanted]
        updates.extend(matched[before : before + limit])

    elif request.hashtags:
        for hashtag in request.hashtags:
            ids = await redis.lrange(HASHTAG_KEY.format(hashtag=hashtag), before, stop)
            updates.extend(await _fetch(ids))

    elif request.user_ids:
        for user_id in request.user_ids:
            # Author updates are stored in a set, not a list, so no lrange pagination here.
            ids = await redis.smembers(USER_KEY.format(user_id=user_id))
            ids = list(ids)[before : before + limit]
            updates.extend(await _fetch(ids))

    else:
        # No filter at all (e.g. the user has no feed tags selected): return
        # the whole firehose from the global index.
        ids = await redis.lrange(ALL_UPDATES_KEY, before, stop)
        updates.extend(await _fetch(ids))

    return updates


@router.post("/comment_to_post", response_model=CommentResponse)
async def comment_to_post(
    comment: Comment,
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client),
):
    """
    Add a top-level comment to an update. Extends the update's (and its
    comment list's) expiration so active threads don't die off.
    """
    user_id = user.get("sub")

    if not await redis.exists(UPDATE_KEY.format(update_id=comment.update_id)):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Update not found or expired")

    comment_id = str(uuid4())
    response = CommentResponse(
        update_id=comment.update_id,
        comment_id=comment_id,
        user_id=user_id,
        nickname=comment.nickname,
        text=comment.text,
    )

    await redis.set(COMMENT_KEY.format(comment_id=comment_id), response.json(), ex=expiration)
    await redis.rpush(COMMENTS_KEY.format(update_id=comment.update_id), comment_id)
    await redis.expire(COMMENTS_KEY.format(update_id=comment.update_id), expiration)

    # Extend the parent update's life since it's still getting engagement.
    await redis.expire(UPDATE_KEY.format(update_id=comment.update_id), expiration)
    await redis.expire(PROGRESS_KEY.format(update_id=comment.update_id), expiration)

    return response


@router.post("/comment_to_comment", response_model=CommentResponse)
async def comment_to_comment(
    comment: Comment,
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client),
):
    """
    Reply to an existing comment. Requires reply_to (the parent comment id).
    Behaves the same as comment_to_post otherwise, including extending TTLs.
    """
    if not comment.reply_to:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="reply_to is required")

    if not await redis.exists(COMMENT_KEY.format(comment_id=comment.reply_to)):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Parent comment not found or expired")

    if not await redis.exists(UPDATE_KEY.format(update_id=comment.update_id)):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Update not found or expired")

    user_id = user.get("sub")
    comment_id = str(uuid4())
    response = CommentResponse(
        update_id=comment.update_id,
        comment_id=comment_id,
        user_id=user_id,
        nickname=comment.nickname,
        text=comment.text,
    )

    await redis.set(COMMENT_KEY.format(comment_id=comment_id), response.json(), ex=expiration)
    await redis.rpush(COMMENTS_KEY.format(update_id=comment.update_id), comment_id)
    await redis.expire(COMMENTS_KEY.format(update_id=comment.update_id), expiration)

    await redis.expire(UPDATE_KEY.format(update_id=comment.update_id), expiration)
    await redis.expire(PROGRESS_KEY.format(update_id=comment.update_id), expiration)

    return response


@router.post("/check_comments", response_model=AllComments)
async def check_comments(
    update_id: str,
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client),
):
    """
    Return all comments (and replies) attached to an update.
    """
    comment_ids = await redis.lrange(COMMENTS_KEY.format(update_id=update_id), 0, -1)
    comments = []
    for comment_id in comment_ids:
        raw = await redis.get(COMMENT_KEY.format(comment_id=comment_id))
        if raw is None:
            continue
        comments.append(CommentResponse.parse_raw(raw))

    return AllComments(update_id=update_id, comments=comments)


@router.post("/check_update_progress", response_model=UpdateProgress)
async def check_update_progress(
    update_id: str,
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client),
):
    """
    Return the view/like/follow/dislike counters for an update.
    """
    if not await redis.exists(PROGRESS_KEY.format(update_id=update_id)):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Update not found or expired")

    raw = await redis.hgetall(PROGRESS_KEY.format(update_id=update_id))
    # redis-py returns str keys/values when decode_responses=True; coerce to int either way.
    counts = {k: int(v) for k, v in raw.items()}

    return UpdateProgress(
        update_id=update_id,
        views=counts.get("views", 0),
        likes=counts.get("likes", 0),
        follows=counts.get("follows", 0),
        dislikes=counts.get("dislikes", 0),
    )


@router.post("/mark_update_read")
async def mark_update_read(
    mark: MarkUpdateRead,
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client),
):
    """
    Record that a user viewed an update, and optionally like/follow/dislike it.
    Views are only counted once per user per update.
    """
    user_id = user.get("sub")
    progress_key = PROGRESS_KEY.format(update_id=mark.update_id)

    if not await redis.exists(UPDATE_KEY.format(update_id=mark.update_id)):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Update not found or expired")

    viewed_key = VIEWED_KEY.format(update_id=mark.update_id, user_id=user_id)
    # SET ... NX only writes (and returns truthy) if the key didn't already exist,
    # so this doubles as a "have we counted this user's view yet" check.
    is_first_view = await redis.set(viewed_key, "1", ex=expiration, nx=True)
    if is_first_view:
        await redis.hincrby(progress_key, "views", 1)

    if mark.like:
        await redis.hincrby(progress_key, "likes", 1)
    if mark.follow:
        await redis.hincrby(progress_key, "follows", 1)
    if mark.dislike:
        await redis.hincrby(progress_key, "dislikes", 1)

    return {"update_id": mark.update_id, "recorded": True}