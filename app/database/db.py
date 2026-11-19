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


def _drop_legacy_contact_id_column(connection) -> None:
    """Remove the stale contact_id column from contact_drops.

    Older databases still carry a NOT NULL contact_id column, but the
    ContactDrop model no longer has one. save_contact_drop never supplies
    contact_id, so every upsert fails with a not-null violation until the
    column is dropped and the schema matches the model again.
    """
    inspector = inspect(connection)
    if not inspector.has_table("contact_drops"):
        return
    columns = {column["name"] for column in inspector.get_columns("contact_drops")}
    if "contact_id" in columns:
        connection.execute(text("ALTER TABLE contact_drops DROP COLUMN contact_id"))


async def init_db() -> None:
    """Create SQL tables and copy legacy comments into LMDB."""
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        await conn.run_sync(_drop_legacy_contact_id_column)
        
        

async def check_db() -> None:
    """Fail fast at startup if the database is unreachable."""
    async with engine.connect() as conn:
        await conn.execute(select(1))


async def close_db() -> None:
    await engine.dispose()
