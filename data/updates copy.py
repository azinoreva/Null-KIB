import json
import os
import time
from typing import Annotated, AsyncGenerator
from uuid import uuid4

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Path as PathParam,
    Request,
    Response,
    status,
)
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
from lmdb import *
from app.models.updates import (
    AcknowledgeUpdate,
    AllComments,
    Categories,
    Comment,
    CommentResponse,
    MarkUpdateRead,
    RequestUpdate,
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
from app.utility.update_feed_cache import (
    BUCKET_SIZE,
    FeedFilters,
    FeedRecordState,
    round_bucket_upper,
    update_feed_cache,
)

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
        # The sequence identifies the fixed 100-row cache bucket.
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


async def _feed_record_state(
    db: AsyncSession, row: Update, categories: list[str] | None = None
) -> FeedRecordState:
    if categories is None:
        grouped = await _categories_for(db, [row.update_id])
        categories = grouped.get(row.update_id, [])
    return FeedRecordState(
        seq=row.seq,
        user_id=row.user_id,
        hashtag=row.hashtag,
        categories=tuple(categories),
    )


async def _load_feed(
    db: AsyncSession, filters: FeedFilters, upper_seq: int
) -> tuple[dict[str, list[dict] | int], int | None, int | None]:
    now = int(time.time())
    base_query = select(Update).where(_live(now))
    if filters.category:
        base_query = base_query.where(
            Update.update_id.in_(
                select(UpdateCategory.update_id).where(
                    UpdateCategory.category == filters.category
                )
            )
        )
    elif filters.categories:
        base_query = base_query.where(
            Update.update_id.in_(
                select(UpdateCategory.update_id).where(
                    UpdateCategory.category.in_(filters.categories)
                )
            )
        )
    elif filters.hashtags:
        base_query = base_query.where(Update.hashtag.in_(filters.hashtags))
    elif filters.user_ids:
        base_query = base_query.where(Update.user_id.in_(filters.user_ids))

    rows = []
    if upper_seq != 0:
        query = base_query.where(
            Update.seq > upper_seq - BUCKET_SIZE,
            Update.seq <= upper_seq,
        )
        result = await db.execute(query.order_by(Update.seq.desc()))
        rows = list(result.scalars())

    if upper_seq == 0 or not rows:
        oldest = await db.execute(
            base_query.with_only_columns(Update.seq)
            .order_by(Update.seq)
            .limit(1)
        )
        oldest_seq = oldest.scalar_one_or_none()
        if oldest_seq is None:
            return {"updates": [], "next_num": 0}, None, None
        upper_seq = round_bucket_upper(oldest_seq)
        fallback_query = base_query.where(
            Update.seq > upper_seq - BUCKET_SIZE,
            Update.seq <= upper_seq,
        ).order_by(Update.seq.desc())
        fallback = await db.execute(fallback_query)
        rows = list(fallback.scalars())

    grouped = await _categories_for(db, [row.update_id for row in rows])
    docs = [_feed_doc(row, grouped.get(row.update_id, [])) for row in rows]
    expires_at = min((row.expires_at for row in rows), default=None)
    data_upper_seq = upper_seq if rows else None
    return {"updates": docs, "next_num": upper_seq}, expires_at, data_upper_seq


async def _refresh_feed_cache(
    db: AsyncSession, records: list[FeedRecordState]
) -> None:
    async def loader(
        filters: FeedFilters, upper_seq: int
    ) -> tuple[dict[str, list[dict] | int], int | None, int | None]:
        return await _load_feed(db, filters, upper_seq)

    await update_feed_cache.refresh_affected(records, loader)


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

    row = Update(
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
    db.add(row)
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

    await _refresh_feed_cache(
        db, [await _feed_record_state(db, row, [c.value for c in updates.categories])]
    )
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
        select(Update).where(
            Update.update_id == payload.update_id, _live(now)
        )
    )
    row = result.scalar_one_or_none()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Update not found or expired"
        )
    if not is_admin and row.user_id != caller_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Not the author of this update"
        )
    old_state = await _feed_record_state(db, row)

    await db.execute(
        delete(Update).where(Update.update_id == payload.update_id)
    )
    await db.commit()
    await _refresh_feed_cache(db, [old_state])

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
    now = int(time.time())
    existing = await db.execute(
        select(Update).where(
            Update.update_id == payload.update_id, _live(now)
        )
    )
    row = existing.scalar_one_or_none()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Update not found or expired"
        )
    old_state = await _feed_record_state(db, row)

    # payload.user_id is ignored: the author was fixed when the post was made.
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
    await _refresh_feed_cache(
        db, [old_state, await _feed_record_state(db, row, categories)]
    )
    return {"message": "Updated"}


# ---------------------------------------------------------------------------
# Feed
# ---------------------------------------------------------------------------

async def _cached_feed_response(
    response: Response,
    db: AsyncSession,
    num: int,
    filters: FeedFilters,
) -> dict[str, list[dict] | int]:
    if num < 0 or (num != 0 and num % BUCKET_SIZE != 0):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"num must be 0 or a positive multiple of {BUCKET_SIZE}",
        )
    filters = filters.normalized()
    response.headers["Cache-Control"] = (
        "public, max-age=0, s-maxage=60, must-revalidate"
    )

    async def loader(
        selected_filters: FeedFilters, upper_seq: int
    ) -> tuple[dict[str, list[dict] | int], int | None, int | None]:
        return await _load_feed(db, selected_filters, upper_seq)

    return await update_feed_cache.get_or_create(filters, num, loader)


@router.get("/get_updates/category/{category}/{num}")
async def get_category_updates(
    response: Response,
    category: str,
    num: int,
    db: AsyncSession = Depends(get_db),
) -> dict[str, list[dict] | int]:
    try:
        parsed_category = Categories(category)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unknown update category",
        ) from None
    return await _cached_feed_response(
        response, db, num, FeedFilters(category=parsed_category.value)
    )


@router.get("/get_updates/hashtags/{hashtags}/{num}")
async def get_hashtag_updates(
    response: Response,
    hashtags: Annotated[str, PathParam(max_length=20)],
    num: int,
    db: AsyncSession = Depends(get_db),
) -> dict[str, list[dict] | int]:
    return await _cached_feed_response(
        response, db, num, FeedFilters(hashtags=(hashtags,))
    )


@router.get("/get_updates/user/{user_id}/{num}")
async def get_user_updates(
    response: Response,
    user_id: Annotated[str, PathParam(min_length=32, max_length=36)],
    num: int,
    db: AsyncSession = Depends(get_db),
) -> dict[str, list[dict] | int]:
    return await _cached_feed_response(
        response, db, num, FeedFilters(user_ids=(user_id,))
    )


@router.get("/get_updates/{num}")
async def get_updates(
    response: Response,
    num: int,
    db: AsyncSession = Depends(get_db),
) -> dict[str, list[dict] | int]:
    return await _cached_feed_response(response, db, num, FeedFilters())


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


@router.get("/get_update/{update_id}")
async def get_update(
    update_id: str,
    db: AsyncSession = Depends(get_db),
):
    """Fetch a single live update by id.

    Reposts carry only the id of the post they quote, so a client that doesn't
    have it cached resolves it here. The document is the same shape the feed
    returns; expired or missing posts are a 404.
    """
    now = int(time.time())
    result = await db.execute(
        select(Update).where(Update.update_id == update_id, _live(now))
    )
    row = result.scalar_one_or_none()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Update not found or expired",
        )
    grouped = await _categories_for(db, [row.update_id])
    return _feed_doc(row, grouped.get(row.update_id, []))
