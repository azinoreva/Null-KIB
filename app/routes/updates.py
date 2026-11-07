import json
import os
import time
from typing import AsyncGenerator
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import StreamingResponse
from redis.asyncio import Redis
from redis.exceptions import ResponseError
from sqlalchemy import delete, insert, select
from sqlalchemy import update as sql_update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.db import SessionLocal, get_db
from app.database.models import Comment as CommentRow
from app.database.models import ReportPost as ReportPostRow
from app.database.models import Update, UpdateCategory, UpdateView
from app.models.updates import (
    AcknowledgeUpdate,
    AllComments,
    Comment,
    CommentResponse,
    MarkUpdateRead,
    RequestUpdate,
    RequestUpdates,
    SentAnnotations,
    DeleteUpdate,
    UpdateProgress,
    UpdatesResponse,
    updatesModel,
    ReportPost
)
from app.utility._redis import get_redis_client
from app.utility.auth import (
    require_annotator_auth,
    require_jwe_auth,
    require_user_or_admin_auth,
)
from app.utility.bans import is_banned

router = APIRouter(prefix="", tags=["messages"])

# Default to 7 days if the env var isn't set, instead of crashing on import.
expiration = int(os.getenv("UPDATE_EXPIRATION", str(60 * 60 * 24 * 7)))

# Only the annotator queue is still in Redis.
ANNOTATOR_STREAM_KEY = "updates:annotator"
ANNOTATOR_GROUP = "annotators"
annotations = bool(os.getenv("ANNOTATIONS", False))


def _live(now: int):
    """Reads must hide expired rows; the sweeper only reclaims space."""
    return Update.expires_at > now


def _feed_doc(row: Update, categories: list[str]) -> dict:
    # Same shape the Redis document had.
    return {
        "update_id": row.update_id,
        # The seq is the pagination cursor: the client sends the lowest seq it
        # has seen back as `before`, so it has to travel with every row.
        "seq": row.seq,
        "nickname": row.nickname,
        "avatar": row.avatar,
        "user_id": row.user_id,
        "media": row.media,
        "text": row.text,
        "categories": categories,
        "hashtag": row.hashtag,
        "annotated": row.annotated,
        "annotations": row.annotations,
        "safety": row.safety,
    }


async def _categories_for(
    db: AsyncSession, update_ids: list[str]
) -> dict[str, list[str]]:
    """One query for a whole page's categories instead of a per-row trip."""
    if not update_ids:
        return {}
    result = await db.execute(
        select(UpdateCategory.update_id, UpdateCategory.category).where(
            UpdateCategory.update_id.in_(update_ids)
        )
    )
    grouped: dict[str, list[str]] = {}
    for update_id, category in result:
        grouped.setdefault(update_id, []).append(category)
    return grouped


def _comment_response(row: CommentRow) -> CommentResponse:
    return CommentResponse(
        update_id=row.update_id,
        comment_id=row.comment_id,
        media=row.media,
        user_id=row.user_id,
        nickname=row.nickname,
        avatar=row.avatar,
        text=row.text,
        reply_to=row.reply_to,
        at_user=row.at_user,
    )


# ---------------------------------------------------------------------------
# Posting
# ---------------------------------------------------------------------------

async def _create_update(
    db: AsyncSession, redis: Redis, user_id: str, updates: updatesModel
) -> str:
    """Insert the update row (plus its categories) and queue annotation.

    Shared by the user and admin posting endpoints. Returns the new update_id.
    """
    update_id = str(uuid4())

    db.add(
        Update(
            update_id=update_id,
            user_id=user_id,
            nickname=updates.nickname,
            avatar=updates.avatar or "",
            text=updates.text,
            media=updates.media,
            hashtag=updates.hashtag if updates.hashtag else None,
            annotated=False,
            expires_at=int(time.time()) + expiration,
        )
    )
    for category in updates.categories:
        db.add(UpdateCategory(update_id=update_id, category=category.value))
    await db.commit()

    if annotations:
        try:
            await redis.xadd(ANNOTATOR_STREAM_KEY, {"update_id": update_id})
        except Exception:
            # Never leave a post that no annotator will ever see.
            await db.execute(delete(Update).where(Update.update_id == update_id))
            await db.commit()
            raise

    return update_id


@router.post("/updates", response_model=UpdatesResponse)
async def write_user_updates(
    updates: updatesModel,
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client),
    db: AsyncSession = Depends(get_db),
):
    """Write a user update for later annotation and retrieval."""
    user_id = user.get("sub")

    # The passport check bounces banned accounts at sign-in, but a token issued
    # before the ban is still valid for a while: refuse their posts too, so
    # banned accounts can never make one.
    if await is_banned(user_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account banned",
        )

    update_id = await _create_update(db, redis, user_id, updates)

    return UpdatesResponse(
        update_id=update_id,
        user_id=user_id,
        nickname=updates.nickname,
        avatar=updates.avatar or "",
        text=updates.text,
        expires=expiration,
        media=updates.media,
        annotated=False,
    )


# ---------------------------------------------------------------------------
# Deleting
# ---------------------------------------------------------------------------

@router.post("/delete_update")
async def delete_update(
    payload: DeleteUpdate,
    caller: dict = Depends(require_user_or_admin_auth),
    redis: Redis = Depends(get_redis_client),
    db: AsyncSession = Depends(get_db),
):
    """Delete an update: by its author, or by an admin.

    A user token may only delete the caller's own post (403 otherwise); an
    admin token may delete any post. Children (categories, comments, views,
    reports) go with the row through ON DELETE CASCADE. If the post was still
    waiting in the annotator queue, its stream entries are removed so no
    annotator labels a dead post.
    """
    is_admin = caller.get("type") == "admin"
    caller_id = caller.get("sub")
    now = int(time.time())

    result = await db.execute(
        select(Update.user_id).where(
            Update.update_id == payload.update_id, _live(now)
        )
    )
    row = result.first()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Update not found or expired"
        )
    if not is_admin and row.user_id != caller_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Not the author of this update"
        )

    await db.execute(
        delete(Update).where(Update.update_id == payload.update_id)
    )
    await db.commit()

    # Best effort: drop any queue entries still pointing at the deleted post.
    # The SSE loop already acks-and-deletes entries whose row is gone, so a
    # failure here only adds one harmless no-op cycle for the annotator.
    try:
        entries = await redis.xrange(ANNOTATOR_STREAM_KEY, min="-", max="+")
        dead = [
            entry_id
            for entry_id, fields in entries
            if fields.get("update_id") == payload.update_id
        ]
        if dead:
            await redis.xdel(ANNOTATOR_STREAM_KEY, *dead)
    except Exception:
        pass

    return {"update_id": payload.update_id, "deleted": True}


# ---------------------------------------------------------------------------
# Annotator queue (Redis stream; bodies come from SQL)
# ---------------------------------------------------------------------------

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
                entries = await redis.xreadgroup(
                    ANNOTATOR_GROUP,
                    consumer,
                    {ANNOTATOR_STREAM_KEY: pending_cursor},
                    count=20,
                )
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

            batch = [
                (stream_id, fields["update_id"])
                for _, stream_entries in entries
                for stream_id, fields in stream_entries
            ]
            if not batch:
                continue

            # One query for the whole batch. The session is closed before we
            # yield, so a slow SSE client never holds a database connection.
            async with SessionLocal() as db:
                result = await db.execute(
                    select(Update).where(
                        Update.update_id.in_([uid for _, uid in batch]),
                        _live(int(time.time())),
                    )
                )
                rows = {row.update_id: row for row in result.scalars()}
                grouped = await _categories_for(
                    db, [row.update_id for row in rows.values()]
                )

            for stream_id, update_id in batch:
                row = rows.get(update_id)
                if row is None:
                    await redis.xack(ANNOTATOR_STREAM_KEY, ANNOTATOR_GROUP, stream_id)
                    await redis.xdel(ANNOTATOR_STREAM_KEY, stream_id)
                    continue

                payload = {
                    "update_id": row.update_id,
                    "user_id": row.user_id,  # new: lets the annotator fill SentAnnotations
                    "nickname": row.nickname,
                    "media": row.media,
                    "text": row.text,
                    "categories": grouped.get(row.update_id, []),
                    "hashtag": row.hashtag,
                }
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
    annotator: dict = Depends(require_annotator_auth),
    db: AsyncSession = Depends(get_db),
):
    # One UPDATE does the existence check, the edit and the TTL refresh.
    # payload.user_id is ignored: the author was fixed when the post was made.
    now = int(time.time())
    result = await db.execute(
        sql_update(Update)
        .where(Update.update_id == payload.update_id, _live(now))
        .values(
            annotated=True,
            annotations=[a.model_dump() for a in payload.annotations],
            # `safety` is a list of flags, so each one is dumped on its own.
            safety=[flag.model_dump() for flag in payload.safety],
            expires_at=now + expiration,
        )
    )
    if result.rowcount == 0:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Update not found or expired"
        )
    # The annotator refines the poster's tags: replace the junction rows with
    # the distinct categories it scored.
    categories = sorted({annotation.category.value for annotation in payload.annotations})
    await db.execute(
        delete(UpdateCategory).where(UpdateCategory.update_id == payload.update_id)
    )
    if categories:
        await db.execute(
            insert(UpdateCategory),
            [
                {"update_id": payload.update_id, "category": category}
                for category in categories
            ],
        )
    await db.commit()
    return {"message": "Updated"}


# ---------------------------------------------------------------------------
# Feed
# Edit this later such that the selection is all that does not have media that even if annotated it should let all but media posts that are not annotated
# ---------------------------------------------------------------------------

@router.post("/get_updates")
async def get_updates(
    request: RequestUpdates,
    user: dict = Depends(require_jwe_auth),
    db: AsyncSession = Depends(get_db),
):
    before = request.before or 0  # seq cursor: only rows below this seq
    limit = request.limit or 20
    now = int(time.time())

    # EXISTS, not JOIN: a post matching several of the user's categories must
    # appear once, not once per matching tag.
    query = select(Update).where(_live(now))
    if request.category:
        query = query.where(
            Update.update_id.in_(
                select(UpdateCategory.update_id).where(
                    UpdateCategory.category == request.category.value
                )
            )
        )
    elif request.categories:
        query = query.where(
            Update.update_id.in_(
                select(UpdateCategory.update_id).where(
                    UpdateCategory.category.in_([c.value for c in request.categories])
                )
            )
        )
    elif request.hashtags:
        query = query.where(Update.hashtag.in_(request.hashtags))
    elif request.user_ids:
        query = query.where(Update.user_id.in_(request.user_ids))

    # Newest first. The cursor is on seq, so pages stay stable while new
    # posts land between requests (an offset would skip or duplicate).
    if before:
        query = query.where(Update.seq < before)
    query = query.order_by(Update.seq.desc()).limit(limit)
    result = await db.execute(query)
    rows = list(result.scalars())
    grouped = await _categories_for(db, [row.update_id for row in rows])
    return [_feed_doc(row, grouped.get(row.update_id, [])) for row in rows]


# ---------------------------------------------------------------------------
# Comments
# ---------------------------------------------------------------------------

async def _bump_update(db: AsyncSession, update_id: str, now: int) -> None:
    """Extend the post's life; rowcount 0 means it is missing or expired."""
    result = await db.execute(
        sql_update(Update)
        .where(Update.update_id == update_id, _live(now))
        .values(expires_at=now + expiration)
    )
    if result.rowcount == 0:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Update not found or expired"
        )


@router.post("/comment_to_post", response_model=CommentResponse)
async def comment_to_post(
    comment: Comment,
    user: dict = Depends(require_jwe_auth),
    db: AsyncSession = Depends(get_db),
):
    """Add a top-level comment. Extends the post's expiration."""
    now = int(time.time())
    await _bump_update(db, comment.update_id, now)

    row = CommentRow(
        comment_id=str(uuid4()),
        update_id=comment.update_id,
        media=comment.media,
        reply_to=None,
        at_user=comment.at_user,
        user_id=user.get("sub"),
        nickname=comment.nickname,
        avatar=comment.avatar or "",
        text=comment.text,
    )
    db.add(row)
    await db.commit()
    return _comment_response(row)


@router.post("/comment_to_comment", response_model=CommentResponse)
async def comment_to_comment(
    comment: Comment,
    user: dict = Depends(require_jwe_auth),
    db: AsyncSession = Depends(get_db),
):
    """Reply to an existing comment on the same update. Requires reply_to."""
    if not comment.reply_to:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="reply_to is required")

    parent = await db.execute(
        select(CommentRow.comment_id).where(
            CommentRow.comment_id == comment.reply_to,
            CommentRow.update_id == comment.update_id,
        )
    )
    if parent.first() is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Parent comment not found or expired"
        )

    await _bump_update(db, comment.update_id, int(time.time()))

    row = CommentRow(
        comment_id=str(uuid4()),
        update_id=comment.update_id,
        reply_to=comment.reply_to,
        media=comment.media,
        avatar=comment.avatar or "",
        at_user=comment.at_user,
        user_id=user.get("sub"),
        nickname=comment.nickname,
        text=comment.text,
    )
    db.add(row)
    await db.commit()
    return _comment_response(row)


@router.post("/check_comments", response_model=AllComments)
async def check_comments(
    update_id: str,
    user: dict = Depends(require_jwe_auth),
    db: AsyncSession = Depends(get_db),
):
    """All comments and replies on an update, oldest first."""
    result = await db.execute(
        select(CommentRow)
        .join(Update, Update.update_id == CommentRow.update_id)
        .where(CommentRow.update_id == update_id, _live(int(time.time())))
        .order_by(CommentRow.seq)
    )
    return AllComments(
        update_id=update_id,
        comments=[_comment_response(row) for row in result.scalars()],
    )


# ---------------------------------------------------------------------------
# Progress
# ---------------------------------------------------------------------------

@router.post("/check_update_progress", response_model=UpdateProgress)
async def check_update_progress(
    update_id: str,
    user: dict = Depends(require_jwe_auth),
    db: AsyncSession = Depends(get_db),
):
    """View/like/follow/dislike counters. """
    result = await db.execute(
        select(Update.views, Update.likes, Update.follows, Update.dislikes).where(
            Update.update_id == update_id,
            _live(int(time.time())),
        )
    )
    row = result.first()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Update not found or expired")

    return UpdateProgress(
        update_id=update_id,
        views=row.views,
        likes=row.likes,
        follows=row.follows,
        dislikes=row.dislikes,
    )


@router.post("/mark_update_read")
async def mark_update_read(
    mark: MarkUpdateRead,
    user: dict = Depends(require_jwe_auth),
    db: AsyncSession = Depends(get_db),
):
    """
    Record a view (once per user per update) and optionally like/follow/dislike.
    """
    user_id = user.get("sub")

    exists = await db.execute(
        select(Update.seq).where(
            Update.update_id == mark.update_id, _live(int(time.time()))
        )
    )
    if exists.first() is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Update not found or expired")

    # The composite primary key is the "count once" guard. This insert has its
    # own transaction: on Postgres a failed statement poisons the one it is in.
    first_view = True
    try:
        db.add(UpdateView(update_id=mark.update_id, user_id=user_id))
        await db.commit()
    except IntegrityError:
        await db.rollback()
        first_view = False

    # Atomic increments in a single UPDATE, never read-modify-write.
    values = {}
    if first_view:
        values["views"] = Update.views + 1
    if mark.like:
        values["likes"] = Update.likes + 1
    if mark.follow:
        values["follows"] = Update.follows + 1
    if mark.dislike:
        values["dislikes"] = Update.dislikes + 1

    if values:
        await db.execute(
            sql_update(Update).where(Update.update_id == mark.update_id).values(**values)
        )
        await db.commit()

    return {"update_id": mark.update_id, "recorded": True}


@router.post("/report-post")
async def report_post(
    Post: ReportPost,
    user: dict = Depends(require_jwe_auth),
    db: AsyncSession = Depends(get_db)   
):
    user_id = user["sub"]
    exists = await db.execute(
        select(Update.seq).where(
            Update.update_id == Post.update_id,
            _live(int(time.time())),
        )
    )
    if exists.first() is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Update not found or expired",
        )

    # Reports are stored independently in reported_posts. Its composite key
    # makes reporting the same update more than once idempotent per user.
    try:
        await db.execute(
            insert(ReportPostRow).values(
                update_id=Post.update_id,
                reporter=user_id,
                category=Post.category.value,
                report=Post.report,
            )
        )
        await db.commit()
    except IntegrityError:
        await db.rollback()

    return {"update_id": Post.update_id, "reported": True}


@router.post("/get_update")
async def get_update(
    request: RequestUpdate,
    user: dict = Depends(require_jwe_auth),
    db: AsyncSession = Depends(get_db),
):
    """Fetch a single live update by id.

    Reposts carry only the id of the post they quote, so a client that doesn't
    have it cached resolves it here. The document is the same shape the feed
    returns; expired or missing posts are a 404.
    """
    now = int(time.time())
    result = await db.execute(
        select(Update).where(Update.update_id == request.update_id, _live(now))
    )
    row = result.scalar_one_or_none()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Update not found or expired",
        )
    grouped = await _categories_for(db, [row.update_id])
    return _feed_doc(row, grouped.get(row.update_id, []))

