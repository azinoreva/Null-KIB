from sqlalchemy import inspect, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.database.models import Base
from app.utility.update_feed_cache import update_feed_cache
from app.utility.config import settings

engine = create_async_engine(settings.database_url, pool_pre_ping=True)
if engine.dialect.name != "postgresql":
    raise RuntimeError("This service only supports PostgreSQL databases.")

SessionLocal = async_sessionmaker(engine, expire_on_commit=False)


async def get_db():
    """FastAPI dependency. One session per request; callers commit explicitly."""
    async with SessionLocal() as session:
        yield session


def _add_missing_avatar_columns(connection) -> None:
    """Patch avatar columns into tables created before they existed.

    ``create_all`` only creates missing tables; it never alters an existing
    one, so a database made before avatars were added would otherwise fail
    every read (and write) with "no such column".
    """
    inspector = inspect(connection)
    for table in ("updates", "comments"):
        if not inspector.has_table(table):
            continue
        columns = {column["name"] for column in inspector.get_columns(table)}
        if "avatar" not in columns:
            connection.execute(
                text(
                    f"ALTER TABLE {table} "
                    "ADD COLUMN avatar VARCHAR(100) NOT NULL DEFAULT ''"
                )
            )


def _add_interaction_columns(connection) -> None:
    """Patch liked/disliked vote columns into update_views.

    ``create_all`` only creates missing tables; it never alters an existing
    one, so a database made before per-user votes existed would fail every
    mark_update_read with "no such column".
    """
    inspector = inspect(connection)
    if not inspector.has_table("update_views"):
        return
    columns = {column["name"] for column in inspector.get_columns("update_views")}
    for column in ("liked", "disliked"):
        if column not in columns:
            connection.execute(
                text(
                    f"ALTER TABLE update_views "
                    f"ADD COLUMN {column} BOOLEAN NOT NULL DEFAULT FALSE"
                )
            )


def _drop_legacy_safety_column(connection) -> None:
    """Remove the standalone safety column now that safety is nested in annotations."""
    inspector = inspect(connection)
    if not inspector.has_table("updates"):
        return
    columns = {column["name"] for column in inspector.get_columns("updates")}
    if "safety" in columns:
        connection.execute(text("ALTER TABLE updates DROP COLUMN safety"))


async def init_db() -> None:
    """Create SQL tables and copy legacy comments into LMDB."""
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        await conn.run_sync(_add_missing_avatar_columns)
        await conn.run_sync(_drop_legacy_safety_column)
        await conn.run_sync(_add_interaction_columns)
        has_legacy_comments = await conn.run_sync(
            lambda connection: inspect(connection).has_table("comments")
        )
        if has_legacy_comments:
            result = await conn.stream(
                text(
                    "SELECT seq, comment_id, update_id, reply_to, at_user, "
                    "user_id, media, nickname, avatar, text "
                    "FROM comments ORDER BY seq"
                )
            )
            batch = []
            async for row in result.mappings():
                batch.append(dict(row))
                if len(batch) == 1000:
                    await update_feed_cache.import_legacy_comments(batch)
                    batch.clear()
            if batch:
                await update_feed_cache.import_legacy_comments(batch)
            await result.close()


async def check_db() -> None:
    """Fail fast at startup if the database is unreachable."""
    async with engine.connect() as conn:
        await conn.execute(select(1))


async def close_db() -> None:
    await engine.dispose()
