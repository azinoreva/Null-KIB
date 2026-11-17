import asyncio
import hashlib
import logging
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Awaitable, Callable
from urllib.parse import quote

import lmdb
import msgpack

from app.models.updates import Categories

logger = logging.getLogger(__name__)
BUCKET_SIZE = 100
CACHE_KEY_PREFIX = b"feed:"
DEFAULT_MAP_SIZE = 500 * 1024 * 1024
# Fixed pool of per-bucket locks (lock striping). A lock-per-key dict would
# grow without bound -- one entry for every filter x bucket combination ever
# requested -- so keys hash onto a fixed pool instead. A bucket's readers and
# writers still share one lock; unrelated buckets only share a lock when they
# collide modulo the pool size, which just serialises them briefly.
LOCK_POOL_SIZE = 128


def round_bucket_upper(seq: int) -> int:
    return ((seq + BUCKET_SIZE - 1) // BUCKET_SIZE) * BUCKET_SIZE


@dataclass(frozen=True)
class FeedRecordState:
    seq: int
    user_id: str
    hashtag: str | None
    categories: tuple[str, ...]


@dataclass(frozen=True)
class FeedFilters:
    category: str | None = None
    categories: tuple[str, ...] = ()
    hashtags: tuple[str, ...] = ()
    user_ids: tuple[str, ...] = ()

    def normalized(self) -> "FeedFilters":
        if self.category:
            return FeedFilters(category=self.category)
        if self.categories:
            return FeedFilters(categories=tuple(sorted(set(self.categories))))
        if self.hashtags:
            return FeedFilters(hashtags=tuple(sorted(set(self.hashtags))))
        if self.user_ids:
            return FeedFilters(user_ids=tuple(sorted(set(self.user_ids))))
        return FeedFilters()

    def cache_name(self) -> str:
        filters = self.normalized()
        if filters.category:
            if filters.category not in {category.value for category in Categories}:
                raise ValueError(f"Unknown feed category: {filters.category}")
            return quote(filters.category, safe="")
        if filters.categories:
            values = "\0".join(filters.categories)
            return "categories_" + hashlib.sha256(values.encode("utf-8")).hexdigest()
        if filters.hashtags:
            return "hashtag_" + quote(filters.hashtags[0], safe="")
        if filters.user_ids:
            return "user_" + quote(filters.user_ids[0], safe="")
        return "all"

    def matches(self, record: FeedRecordState) -> bool:
        filters = self.normalized()
        if filters.category:
            return filters.category in record.categories
        if filters.categories:
            return any(category in record.categories for category in filters.categories)
        if filters.hashtags:
            return record.hashtag in filters.hashtags
        if filters.user_ids:
            return record.user_id in filters.user_ids
        return True


FeedResponse = dict[str, list[dict] | int]
FeedLoader = Callable[
    [FeedFilters, int], Awaitable[tuple[FeedResponse, int | None, int | None]]
]


class UpdateFeedCache:
    """LMDB-backed cache for sequence-bucket update feeds."""

    # The Elixir counterpart should use CubeDB for this feed cache.
    def __init__(
        self,
        directory: str | Path | None = None,
        map_size: int | None = None,
    ):
        self.directory = Path(
            directory or os.getenv("UPDATE_CACHE_DIR", "data/update_cache")
        )
        self.map_size = map_size or int(
            os.getenv("UPDATE_CACHE_MAP_SIZE", str(DEFAULT_MAP_SIZE))
        )
        if self.map_size <= 0:
            raise ValueError("UPDATE_CACHE_MAP_SIZE must be a positive number")
        self._env: lmdb.Environment | None = None
        self._env_lock = threading.Lock()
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

    @classmethod
    def _filters_payload(cls, filters: FeedFilters) -> dict:
        filters = filters.normalized()
        return {
            "category": filters.category,
            "categories": list(filters.categories),
            "hashtags": list(filters.hashtags),
            "user_ids": list(filters.user_ids),
        }

    @staticmethod
    def _decode(value: bytes) -> dict | None:
        try:
            data = msgpack.unpackb(value, raw=False, strict_map_key=False)
        except ValueError as exc:
            logger.warning("Ignoring invalid LMDB update feed record: %s", exc)
            return None
        if not isinstance(data, dict):
            logger.warning("Ignoring invalid LMDB update feed record")
            return None
        return data

    @staticmethod
    def _valid_response(response: object) -> bool:
        return (
            isinstance(response, dict)
            and isinstance(response.get("updates"), list)
            and all(isinstance(item, dict) for item in response["updates"])
            and isinstance(response.get("next_num"), int)
        )

    def _key(self, filters: FeedFilters, upper_seq: int) -> bytes:
        name = filters.normalized().cache_name()
        return CACHE_KEY_PREFIX + name.encode("utf-8") + b":" + str(upper_seq).encode()

    def _read(
        self, key: bytes, filters: FeedFilters
    ) -> FeedResponse | None:
        env = self._environment()
        with env.begin() as transaction:
            raw_value = transaction.get(key)
        if raw_value is None:
            return None
        data = self._decode(raw_value)
        if data is None:
            self._delete_if_unchanged(key, raw_value)
            return None
        if data.get("filters") != self._filters_payload(filters):
            self._delete_if_unchanged(key, raw_value)
            return None
        expires_at = data.get("expires_at")
        if expires_at is not None and (
            not isinstance(expires_at, int) or expires_at <= int(time.time())
        ):
            self._delete_if_unchanged(key, raw_value)
            return None
        response = data.get("response")
        if not self._valid_response(response):
            logger.warning("Ignoring invalid cached update feed for key %r", key)
            self._delete_if_unchanged(key, raw_value)
            return None
        return response

    def _delete_if_unchanged(self, key: bytes, value: bytes) -> None:
        with self._environment().begin(write=True) as transaction:
            if transaction.get(key) == value:
                transaction.delete(key)

    def _write(
        self,
        key: bytes,
        filters: FeedFilters,
        response: FeedResponse,
        expires_at: int | None,
        data_upper_seq: int | None,
    ) -> None:
        if not self._valid_response(response):
            raise ValueError("Update feed loader returned an invalid response")
        value = msgpack.packb(
            {
                "response": response,
                "expires_at": expires_at,
                "data_upper_seq": data_upper_seq,
                "filters": self._filters_payload(filters),
            },
            use_bin_type=True,
        )
        env = self._environment()
        with env.begin(write=True) as transaction:
            transaction.put(key, value)

    @staticmethod
    def _comment_key(update_id: str) -> bytes:
        return b"comments:" + update_id.encode("utf-8")

    @staticmethod
    def _unpack_comments(value: bytes | None, update_id: str) -> list[dict]:
        if value is None:
            return []
        try:
            comments = msgpack.unpackb(value, raw=False, strict_map_key=False)
        except ValueError as exc:
            logger.exception("Corrupt LMDB comments for update %s", update_id)
            raise RuntimeError(f"Unable to read comments for update {update_id}") from exc
        if not isinstance(comments, list) or not all(
            isinstance(comment, dict) for comment in comments
        ):
            raise RuntimeError(f"Invalid LMDB comment list for update {update_id}")
        return comments

    def _append_comments_sync(self, update_id: str, comments: list[dict]) -> None:
        key = self._comment_key(update_id)
        with self._environment().begin(write=True) as transaction:
            existing = self._unpack_comments(transaction.get(key), update_id)
            existing_ids = {item.get("comment_id") for item in existing}
            for comment in comments:
                comment_id = comment.get("comment_id")
                if comment_id not in existing_ids:
                    existing.append(comment)
                    existing_ids.add(comment_id)
            transaction.put(key, msgpack.packb(existing, use_bin_type=True))

    async def append_comment(self, comment: dict) -> None:
        await asyncio.to_thread(
            self._append_comments_sync, comment["update_id"], [comment]
        )

    async def import_legacy_comments(self, comments: list[dict]) -> None:
        grouped: dict[str, list[dict]] = {}
        for comment in comments:
            grouped.setdefault(comment["update_id"], []).append(comment)
        for update_id, update_comments in grouped.items():
            await asyncio.to_thread(
                self._append_comments_sync, update_id, update_comments
            )

    def _get_comments_sync(self, update_id: str) -> list[dict]:
        key = self._comment_key(update_id)
        with self._environment().begin() as transaction:
            return self._unpack_comments(transaction.get(key), update_id)

    async def get_comments(self, update_id: str) -> list[dict]:
        return await asyncio.to_thread(self._get_comments_sync, update_id)

    def _delete_comment_sync(
        self, update_id: str, comment_id: str, user_id: str
    ) -> bool:
        key = self._comment_key(update_id)
        with self._environment().begin(write=True) as transaction:
            comments = self._unpack_comments(transaction.get(key), update_id)
            remaining = []
            found = False
            for comment in comments:
                if comment.get("comment_id") == comment_id:
                    if comment.get("user_id") != user_id:
                        raise PermissionError("Not the author of this comment")
                    found = True
                    continue
                remaining.append(comment)
            if not found:
                return False
            if remaining:
                transaction.put(key, msgpack.packb(remaining, use_bin_type=True))
            else:
                transaction.delete(key)
            return True

    async def delete_comment(
        self, update_id: str, comment_id: str, user_id: str
    ) -> bool:
        return await asyncio.to_thread(
            self._delete_comment_sync, update_id, comment_id, user_id
        )

    def _delete_comments_for_update_sync(self, update_id: str) -> None:
        self._delete_comments_for_updates_sync([update_id])

    async def delete_comments_for_update(self, update_id: str) -> None:
        await asyncio.to_thread(self._delete_comments_for_update_sync, update_id)

    def _delete_comments_for_updates_sync(self, update_ids: list[str]) -> None:
        with self._environment().begin(write=True) as transaction:
            for update_id in update_ids:
                transaction.delete(self._comment_key(update_id))

    async def delete_comments_for_updates(self, update_ids: list[str]) -> None:
        if update_ids:
            await asyncio.to_thread(
                self._delete_comments_for_updates_sync, update_ids
            )

    def _list_comment_update_ids_sync(self) -> list[str]:
        """Every update_id that has a comment list in LMDB."""
        prefix = b"comments:"
        ids: list[str] = []
        env = self._environment()
        with env.begin() as transaction:
            cursor = transaction.cursor()
            if not cursor.set_range(prefix):
                return ids
            for key, _ in cursor:
                if not key.startswith(prefix):
                    break
                ids.append(key[len(prefix):].decode("utf-8", errors="replace"))
        return ids

    async def list_comment_update_ids(self) -> list[str]:
        return await asyncio.to_thread(self._list_comment_update_ids_sync)

    def _lock_for(self, key: bytes) -> asyncio.Lock:
        return self._locks[hash(key) % LOCK_POOL_SIZE]

    async def get_or_create(
        self, filters: FeedFilters, upper_seq: int, loader: FeedLoader
    ) -> FeedResponse:
        filters = filters.normalized()
        key = self._key(filters, upper_seq)
        async with self._lock_for(key):
            cached = await asyncio.to_thread(self._read, key, filters)
            if cached is not None:
                return cached
            response, expires_at, data_upper_seq = await loader(filters, upper_seq)
            await asyncio.to_thread(
                self._write,
                key,
                filters,
                response,
                expires_at,
                data_upper_seq,
            )
            return response

    def _matching_records(
        self, records: list[FeedRecordState]
    ) -> list[tuple[bytes, FeedFilters, int, int | None]]:
        env = self._environment()
        matches = []
        with env.begin() as transaction:
            cursor = transaction.cursor()
            if not cursor.set_range(CACHE_KEY_PREFIX):
                return matches
            for key, raw_value in cursor:
                if not key.startswith(CACHE_KEY_PREFIX):
                    break
                data = self._decode(raw_value)
                if data is None:
                    continue
                values = data.get("filters")
                if not isinstance(values, dict):
                    continue
                try:
                    filters = FeedFilters(
                        category=values.get("category"),
                        categories=tuple(values.get("categories", ())),
                        hashtags=tuple(values.get("hashtags", ())),
                        user_ids=tuple(values.get("user_ids", ())),
                    ).normalized()
                    key_upper_seq = int(key.rsplit(b":", 1)[1])
                except (TypeError, ValueError, IndexError):
                    logger.warning("Ignoring invalid LMDB update feed key %r", key)
                    continue
                data_upper_seq = data.get("data_upper_seq")
                cache_buckets = {
                    round_bucket_upper(record.seq)
                    for record in records
                    if filters.matches(record)
                }
                if not cache_buckets:
                    continue
                if (
                    key_upper_seq != 0
                    and key_upper_seq not in cache_buckets
                    and data_upper_seq not in cache_buckets
                ):
                    continue
                matches.append((key, filters, key_upper_seq, data_upper_seq))
        return matches

    async def refresh_affected(
        self,
        records: list[FeedRecordState],
        loader: FeedLoader,
    ) -> None:
        if not records:
            return
        cached_records = await asyncio.to_thread(self._matching_records, records)
        for key, filters, requested_upper_seq, _ in cached_records:
            async with self._lock_for(key):
                response, expires_at, data_upper_seq = await loader(
                    filters, requested_upper_seq
                )
                await asyncio.to_thread(
                    self._write,
                    key,
                    filters,
                    response,
                    expires_at,
                    data_upper_seq,
                )

    def close(self) -> None:
        if self._env is not None:
            self._env.close()
            self._env = None


update_feed_cache = UpdateFeedCache()
