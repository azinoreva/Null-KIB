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
from sqlalchemy import case, delete, insert, select, text
from sqlalchemy import update as sql_update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.db import SessionLocal, get_db
from app.database.models import ReportPost as ReportPostRow
from app.database.models import Update, UpdateCategory, UpdateView
from app.models.updates import (
    AllComments,
    Categories,
    Comment,
    CommentResponse,
    DeleteComment,
    MarkUpdateRead,
    DeleteUpdate,
    UpdateProgress,
    UpdatesResponse,
    updatesModel,
    ReportPost
)
from app.utility._redis import get_redis_client
from app.utility.auth import (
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
NOTIFICATIONS_KEY_PREFIX = "notifications:"
NOTIFICATIONS_READ_SCRIPT = """
local notifications = redis.call('LRANGE', KEYS[1], 0, -1)
if #notifications > 0 then
    redis.call('DEL', KEYS[1])
end
return notifications
"""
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


def _comment_response(row: dict) -> CommentResponse:
    return CommentResponse.model_validate(row)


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
    db: AsyncSession, user_id: str, updates: updatesModel
) -> str:
    """Insert the update row and notify listeners that it was created.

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

    await db.execute(
        text("SELECT pg_notify('symbiote_update_created', :payload)"),
        {"payload": update_id},
    )
    await db.commit()
    await _refresh_feed_cache(
        db, [await _feed_record_state(db, row, [c.value for c in updates.categories])]
    )
    return update_id


@router.post("/updates", response_model=UpdatesResponse)
async def write_user_updates(
    updates: updatesModel,
    user: dict = Depends(require_jwe_auth),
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

    update_id = await _create_update(db, user_id, updates)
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
    await update_feed_cache.delete_comments_for_update(payload.update_id)
    await _refresh_feed_cache(db, [old_state])



    return {"update_id": payload.update_id, "deleted": True}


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
        "public, max-age=0, s-maxage=120, must-revalidate"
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

async def _bump_update(db: AsyncSession, update_id: str, now: int) -> str:
    """Extend the post's life and return its owner; missing/expired means 404."""
    result = await db.execute(
        sql_update(Update)
        .where(Update.update_id == update_id, _live(now))
        .values(expires_at=now + expiration)
        .returning(Update.user_id)
    )
    owner_id = result.scalar_one_or_none()
    if owner_id is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Update not found or expired"
        )
    return owner_id


async def _queue_comment_notifications(
    redis: Redis,
    comment_row: dict,
    recipients: dict[str, bool],
) -> None:
    """Queue one comment event per recipient; the bool marks a direct mention."""
    for recipient_id, mentioned in recipients.items():
        if recipient_id == comment_row["user_id"]:
            continue
        notification = {
            "type": "comment",
            "update_id": comment_row["update_id"],
            "comment_id": comment_row["comment_id"],
            "user_id": comment_row["user_id"],
            "nickname": comment_row["nickname"],
            "mentioned": mentioned,
        }
        await redis.rpush(
            NOTIFICATIONS_KEY_PREFIX + recipient_id,
            json.dumps(notification, separators=(",", ":")),
        )


@router.post("/comment_to_post", response_model=CommentResponse)
async def comment_to_post(
    comment: Comment,
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client),
    db: AsyncSession = Depends(get_db),
):
    """Add a top-level comment. Extends the post's expiration."""
    now = int(time.time())
    owner_id = await _bump_update(db, comment.update_id, now)
    await db.commit()
    row = {
        "comment_id": str(uuid4()),
        "update_id": comment.update_id,
        "media": comment.media,
        "reply_to": None,
        "at_user": comment.at_user,
        "user_id": user["sub"],
        "nickname": comment.nickname,
        "avatar": comment.avatar or "",
        "text": comment.text,
    }
    await update_feed_cache.append_comment(row)
    recipients = {}
    if owner_id != row["user_id"]:
        recipients[owner_id] = False
    if comment.at_user and comment.at_user != row["user_id"]:
        recipients[comment.at_user] = True
    await _queue_comment_notifications(redis, row, recipients)
    return _comment_response(row)


@router.post("/comment_to_comment", response_model=CommentResponse)
async def comment_to_comment(
    comment: Comment,
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client),
    db: AsyncSession = Depends(get_db),
):
    """Reply to an existing comment on the same update. Requires reply_to."""
    if not comment.reply_to:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="reply_to is required")

    comments = await update_feed_cache.get_comments(comment.update_id)
    if not any(row.get("comment_id") == comment.reply_to for row in comments):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Parent comment not found or expired"
        )

    await _bump_update(db, comment.update_id, int(time.time()))
    await db.commit()
    row = {
        "comment_id": str(uuid4()),
        "update_id": comment.update_id,
        "reply_to": comment.reply_to,
        "media": comment.media,
        "avatar": comment.avatar or "",
        "at_user": comment.at_user,
        "user_id": user["sub"],
        "nickname": comment.nickname,
        "text": comment.text,
    }
    await update_feed_cache.append_comment(row)
    if comment.at_user:
        await _queue_comment_notifications(redis, row, {comment.at_user: True})
    return _comment_response(row)


@router.get("/check_comments/{update_id}", response_model=AllComments)
async def check_comments(
    response: Response,
    update_id: str,
):
    """Return comments from LMDB; shared CDN caches the response for 120 seconds."""
    response.headers["Cache-Control"] = (
        "public, max-age=0, s-maxage=120, must-revalidate"
    )
    rows = await update_feed_cache.get_comments(update_id)
    return AllComments(
        update_id=update_id,
        comments=[_comment_response(row) for row in rows],
    )


@router.post("/delete_comment")
async def delete_comment(
    payload: DeleteComment,
    user: dict = Depends(require_jwe_auth),
    db: AsyncSession = Depends(get_db),
):
    """Delete a comment only when the caller authored that comment."""
    exists = await db.execute(
        select(Update.seq).where(
            Update.update_id == payload.update_id,
            _live(int(time.time())),
        )
    )
    if exists.first() is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Update not found or expired",
        )

    try:
        deleted = await update_feed_cache.delete_comment(
            payload.update_id, payload.comment_id, user["sub"]
        )
    except PermissionError:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not the author of this comment",
        ) from None
    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Comment not found",
        )
    return {
        "update_id": payload.update_id,
        "comment_id": payload.comment_id,
        "deleted": True,
    }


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
    Record a view (once per user per update) and optionally like, follow,
    dislike, or unfollow the poster.

    One like and one dislike per person: the caller's vote lives on their
    update_views row. Repeating a vote is a no-op, and voting the other way
    moves it (the previous counter is decremented), so a user can never stack
    a like and a dislike on the same post. If a request carries both like and
    dislike, the dislike wins.
    """
    user_id = user.get("sub")

    exists = await db.execute(
        select(Update.seq).where(
            Update.update_id == mark.update_id, _live(int(time.time()))
        )
    )
    if exists.first() is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Update not found or expired")

    # Dislike wins when a request carries both (same convention as the
    # follow/unfollow pair below).
    like_request = mark.like and not mark.dislike
    dislike_request = mark.dislike

    # The composite primary key is the "count once" guard, and the row also
    # carries this user's like/dislike state. Read it under a row lock so
    # concurrent votes for the same (update, user) pair serialise.
    first_view = False
    previously_liked = previously_disliked = False
    view_row = (
        await db.execute(
            select(UpdateView)
            .where(
                UpdateView.update_id == mark.update_id,
                UpdateView.user_id == user_id,
            )
            .with_for_update()
        )
    ).scalar_one_or_none()

    if view_row is not None:
        # Repeat visit: derive the counter deltas from what actually changed.
        previously_liked = view_row.liked
        previously_disliked = view_row.disliked
        if dislike_request:
            view_row.disliked = True
            view_row.liked = False
        elif like_request:
            view_row.liked = True
            view_row.disliked = False
        await db.commit()
    else:
        # First visit: the insert itself is the count-once guard. This has
        # its own transaction: on Postgres a failed statement poisons the
        # one it is in.
        try:
            db.add(
                UpdateView(
                    update_id=mark.update_id,
                    user_id=user_id,
                    liked=like_request,
                    disliked=dislike_request,
                )
            )
            await db.commit()
            first_view = True
        except IntegrityError:
            # A concurrent first visit won the race; re-read the winner's
            # row and fold this vote in on top of it.
            await db.rollback()
            view_row = (
                await db.execute(
                    select(UpdateView)
                    .where(
                        UpdateView.update_id == mark.update_id,
                        UpdateView.user_id == user_id,
                    )
                    .with_for_update()
                )
            ).scalar_one()
            previously_liked = view_row.liked
            previously_disliked = view_row.disliked
            if dislike_request:
                view_row.disliked = True
                view_row.liked = False
            elif like_request:
                view_row.liked = True
                view_row.disliked = False
            await db.commit()

    # Atomic increments in a single UPDATE, never read-modify-write. An
    # unfollow decrements follows, clamped at 0. If a request carries both
    # follow and unfollow, the decrement wins (last write below).
    values = {}
    if first_view:
        values["views"] = Update.views + 1
    if like_request and not previously_liked:
        values["likes"] = Update.likes + 1
    if like_request and previously_disliked:
        values["dislikes"] = case((Update.dislikes > 0, Update.dislikes - 1), else_=0)
    if dislike_request and not previously_disliked:
        values["dislikes"] = Update.dislikes + 1
    if dislike_request and previously_liked:
        values["likes"] = case((Update.likes > 0, Update.likes - 1), else_=0)
    if mark.follow:
        values["follows"] = Update.follows + 1
    if mark.unfollow:
        values["follows"] = case(
            (Update.follows > 0, Update.follows - 1), else_=0
        )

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


@router.get("/notifications")
async def get_notifications(
    response: Response,
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client),
):
    """Atomically return and clear the caller's notification list."""
    response.headers["Cache-Control"] = "private, no-store"
    key = NOTIFICATIONS_KEY_PREFIX + user["sub"]
    notifications = await redis.eval(NOTIFICATIONS_READ_SCRIPT, 1, key)
    return {"notifications": [json.loads(item) for item in notifications]}
