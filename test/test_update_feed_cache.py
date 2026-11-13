import asyncio
import tempfile
import unittest

import msgpack

from app.utility.update_feed_cache import (
    FeedFilters,
    FeedRecordState,
    UpdateFeedCache,
    round_bucket_upper,
)


class TestUpdateFeedCache(unittest.TestCase):
    def test_comments_append_flatly_delete_by_author_and_clear_with_update(self):
        async def run():
            with tempfile.TemporaryDirectory() as temporary:
                cache = UpdateFeedCache(temporary)
                comments = [
                    {
                        "update_id": "update-1",
                        "comment_id": "comment-1",
                        "user_id": "author-1",
                        "reply_to": None,
                        "text": "first",
                    },
                    {
                        "update_id": "update-1",
                        "comment_id": "comment-2",
                        "user_id": "author-2",
                        "reply_to": "comment-1",
                        "text": "reply",
                    },
                ]
                try:
                    await cache.append_comment(comments[0])
                    await cache.append_comment(comments[1])
                    await cache.append_comment(comments[1])
                    self.assertEqual(await cache.get_comments("update-1"), comments)

                    with self.assertRaises(PermissionError):
                        await cache.delete_comment(
                            "update-1", "comment-1", "author-2"
                        )
                    self.assertEqual(await cache.get_comments("update-1"), comments)

                    self.assertTrue(
                        await cache.delete_comment(
                            "update-1", "comment-1", "author-1"
                        )
                    )
                    self.assertEqual(
                        await cache.get_comments("update-1"), [comments[1]]
                    )

                    await cache.delete_comments_for_update("update-1")
                    self.assertEqual(await cache.get_comments("update-1"), [])
                finally:
                    cache.close()

        asyncio.run(run())

    def test_empty_result_is_saved_and_reused_in_lmdb(self):
        async def run():
            with tempfile.TemporaryDirectory() as temporary:
                cache = UpdateFeedCache(temporary)
                calls = 0

                async def loader(filters, upper_seq):
                    nonlocal calls
                    calls += 1
                    return {"updates": [], "next_num": upper_seq}, None, None

                try:
                    first = await cache.get_or_create(
                        FeedFilters(category="politics"), 200, loader
                    )
                    second = await cache.get_or_create(
                        FeedFilters(category="politics"), 200, loader
                    )

                    self.assertEqual(first, {"updates": [], "next_num": 200})
                    self.assertEqual(second, first)
                    self.assertEqual(calls, 1)
                    key = cache._key(FeedFilters(category="politics"), 200)
                    with cache._environment().begin() as transaction:
                        stored = msgpack.unpackb(
                            transaction.get(key), raw=False, strict_map_key=False
                        )
                    self.assertEqual(stored["response"], first)
                finally:
                    cache.close()

        asyncio.run(run())

    def test_refreshes_only_cached_filters_matching_changed_record(self):
        async def run():
            with tempfile.TemporaryDirectory() as temporary:
                cache = UpdateFeedCache(temporary)
                loaded = []

                async def loader(filters, upper_seq):
                    loaded.append(filters.normalized())
                    return (
                        {"updates": [], "next_num": upper_seq},
                        None,
                        upper_seq,
                    )

                try:
                    for category in ("politics", "technology", "news"):
                        await cache.get_or_create(
                            FeedFilters(category=category), 200, loader
                        )
                    await cache.get_or_create(FeedFilters(), 200, loader)
                    loaded.clear()

                    before = FeedRecordState(
                        seq=179,
                        user_id="user-1",
                        hashtag="world",
                        categories=("politics",),
                    )
                    after = FeedRecordState(
                        seq=179,
                        user_id="user-1",
                        hashtag="world",
                        categories=("technology",),
                    )
                    await cache.refresh_affected([before, after], loader)

                    self.assertEqual(
                        {filters.cache_name() for filters in loaded},
                        {"politics", "technology", "all"},
                    )
                finally:
                    cache.close()

        asyncio.run(run())

    def test_refreshes_zero_bucket_cache_when_fallback_data_changes(self):
        async def run():
            with tempfile.TemporaryDirectory() as temporary:
                cache = UpdateFeedCache(temporary)
                calls = []

                async def loader(filters, upper_seq):
                    calls.append(upper_seq)
                    return (
                        {"updates": [{"seq": 5501}], "next_num": 5600},
                        9999999999,
                        5600,
                    )

                try:
                    await cache.get_or_create(FeedFilters(), 0, loader)
                    calls.clear()
                    change = FeedRecordState(
                        seq=5599,
                        user_id="user-1",
                        hashtag=None,
                        categories=(),
                    )
                    await cache.refresh_affected([change], loader)

                    self.assertEqual(calls, [0])
                finally:
                    cache.close()

        asyncio.run(run())

    def test_rounds_sequences_up_to_bucket_upper_bound(self):
        self.assertEqual(round_bucket_upper(5433), 5500)
        self.assertEqual(round_bucket_upper(5501), 5600)
        self.assertEqual(round_bucket_upper(5500), 5500)

    def test_oldest_bucket_response_is_cached_with_rounded_next_number(self):
        async def run():
            with tempfile.TemporaryDirectory() as temporary:
                cache = UpdateFeedCache(temporary)
                calls = 0

                async def loader(filters, upper_seq):
                    nonlocal calls
                    calls += 1
                    self.assertEqual(upper_seq, 0)
                    return (
                        {"updates": [{"seq": 5433}], "next_num": 5500},
                        9999999999,
                        5500,
                    )

                try:
                    first = await cache.get_or_create(FeedFilters(), 0, loader)
                    second = await cache.get_or_create(FeedFilters(), 0, loader)

                    expected = {"updates": [{"seq": 5433}], "next_num": 5500}
                    self.assertEqual(first, expected)
                    self.assertEqual(second, expected)
                    self.assertEqual(calls, 1)
                finally:
                    cache.close()

        asyncio.run(run())


if __name__ == "__main__":
    unittest.main()
