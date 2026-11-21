import asyncio
import logging
import os
import threading
import time
from pathlib import Path

import lmdb
import msgpack

logger = logging.getLogger(__name__)

PRESENCE_KEY_PREFIX = b"presence:"
DEFAULT_MAP_SIZE = 10 * 1024 * 1024  # 10 MiB is plenty for presence records.
DEFAULT_TTL_SECONDS = 5 * 60  # Presence leases expire after 5 minutes.
LOCK_POOL_SIZE = 16


class PresenceCache:
    """LMDB-backed per-user presence cache with a fixed TTL.

    Each user_id maps to a single record that stores when the user last announced
    their presence and when the lease expires. Records are deleted lazily when
    they are read past expiry, so no background sweeper is required.
    """

    def __init__(
        self,
        directory: str | Path | None = None,
        map_size: int | None = None,
        ttl_seconds: int | None = None,
    ):
        self.directory = Path(
            directory or os.getenv("PRESENCE_CACHE_DIR", "data/presence_cache")
        )
        self.map_size = map_size or int(
            os.getenv("PRESENCE_CACHE_MAP_SIZE", str(DEFAULT_MAP_SIZE))
        )
        self.ttl_seconds = ttl_seconds or int(
            os.getenv("PRESENCE_CACHE_TTL_SECONDS", str(DEFAULT_TTL_SECONDS))
        )
        if self.map_size <= 0:
            raise ValueError("PRESENCE_CACHE_MAP_SIZE must be a positive number")
        if self.ttl_seconds <= 0:
            raise ValueError("PRESENCE_CACHE_TTL_SECONDS must be a positive number")
        self._env: lmdb.Environment | None = None
        self._env_lock = threading.Lock()
        # Fixed pool of locks so concurrent writes for the same user are
        # serialised without growing an unbounded per-user lock dict.
        self._locks: list[asyncio.Lock] = [
            asyncio.Lock() for _ in range(LOCK_POOL_SIZE)
        ]

    def _environment(self) -> lmdb.Environment:
        if self._env is None:
            with self._env_lock:
                if self._env is None:
                    self.directory.mkdir(parents=True, exist_ok=True)
                    self._env = lmdb.open(
                        str(self.directory),
                        map_size=self.map_size,
                        subdir=True,
                        create=True,
                        lock=True,
                        max_dbs=1,
                    )
        return self._env

    def _lock_for(self, key: bytes) -> asyncio.Lock:
        return self._locks[hash(key) % LOCK_POOL_SIZE]

    @staticmethod
    def _key(user_id: str) -> bytes:
        return PRESENCE_KEY_PREFIX + user_id.encode("utf-8")

    @staticmethod
    def _encode(user_id: str, expires_at: int) -> bytes:
        return msgpack.packb(
            {"user_id": user_id, "expires_at": expires_at}, use_bin_type=True
        )

    @staticmethod
    def _decode(value: bytes | None) -> dict | None:
        if value is None:
            return None
        try:
            data = msgpack.unpackb(value, raw=False, strict_map_key=False)
        except ValueError as exc:
            logger.warning("Ignoring invalid LMDB presence record: %s", exc)
            return None
        if not isinstance(data, dict):
            logger.warning("Ignoring invalid LMDB presence record")
            return None
        return data

    def _read(self, user_id: str) -> bool:
        """True if the user has a non-expired presence record.

        Expired records are removed on read so stale leases do not linger.
        """
        key = self._key(user_id)
        env = self._environment()
        with env.begin() as transaction:
            raw_value = transaction.get(key)
        data = self._decode(raw_value)
        if data is None:
            return False
        expires_at = data.get("expires_at")
        if not isinstance(expires_at, int) or expires_at <= int(time.time()):
            self._delete_if_unchanged(key, raw_value)
            return False
        return True

    def _delete_if_unchanged(self, key: bytes, value: bytes) -> None:
        with self._environment().begin(write=True) as transaction:
            if transaction.get(key) == value:
                transaction.delete(key)

    def _write(self, user_id: str, expires_at: int) -> None:
        key = self._key(user_id)
        value = self._encode(user_id, expires_at)
        env = self._environment()
        with env.begin(write=True) as transaction:
            transaction.put(key, value)

    async def mark_present(self, user_id: str, ttl_seconds: int | None = None) -> None:
        """Mark `user_id` as present, refreshing or creating their lease."""
        ttl = self.ttl_seconds if ttl_seconds is None else int(ttl_seconds)
        expires_at = int(time.time()) + ttl
        key = self._key(user_id)
        async with self._lock_for(key):
            await asyncio.to_thread(self._write, user_id, expires_at)

    async def is_present(self, user_id: str) -> bool:
        """Return True if `user_id` currently has a valid presence lease."""
        key = self._key(user_id)
        async with self._lock_for(key):
            return await asyncio.to_thread(self._read, user_id)

    async def get_online(self, user_ids: list[str]) -> list[str]:
        """Return the subset of `user_ids` that currently have a valid lease.

        The order of the input list is preserved; duplicates are returned once
        per matching input position.
        """
        online: list[str] = []
        for user_id in user_ids:
            if await self.is_present(user_id):
                online.append(user_id)
        return online

    def close(self) -> None:
        if self._env is not None:
            self._env.close()
            self._env = None


presence_cache = PresenceCache()
