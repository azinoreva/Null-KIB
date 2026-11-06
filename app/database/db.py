from sqlalchemy import inspect, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.database.models import Base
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
                    "ADD COLUMN avatar VARCHAR(5000) NOT NULL DEFAULT ''"
                )
            )


async def init_db() -> None:
    """Ensure the PostgreSQL schema exists."""
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        await conn.run_sync(_add_missing_avatar_columns)


async def check_db() -> None:
    """Fail fast at startup if the database is unreachable."""
    async with engine.connect() as conn:
        await conn.execute(select(1))


async def close_db() -> None:
    await engine.dispose()
