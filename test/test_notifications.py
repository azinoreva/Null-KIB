import json
import os
import unittest
from unittest.mock import AsyncMock, patch

from fastapi import Response

os.environ.setdefault(
    "DATABASE_URL", "postgresql+asyncpg://test:test@localhost/test"
)

from app.models.updates import Comment
from app.routes import updates


POST_OWNER = "o" * 32
COMMENTER = "c" * 32
MENTIONED_USER = "m" * 32
UPDATE_ID = "update-1"


class FakeRedis:
    def __init__(self):
        self.notifications = []
        self.eval_args = None

    async def lpush(self, key, value):
        self.notifications.append((key, value))

    async def rpush(self, key, value):
        self.notifications.append((key, json.loads(value)))

    async def eval(self, script, number_of_keys, key):
        self.eval_args = (script, number_of_keys, key)
        return ['{"type":"comment","update_id":"update-1"}']


class FakeDB:
    async def commit(self):
        pass


class TestNotifications(unittest.IsolatedAsyncioTestCase):
    async def test_create_update_does_not_use_redis_task_queue(self):
        updates_model = updates.updatesModel.model_validate(
            {
                "nickname": "Poster",
                "media": False,
                "text": "A post",
                "categories": ["news"],
            }
        )
        with (
            patch.object(updates, "is_banned", new=AsyncMock(return_value=False)),
            patch.object(
                updates, "_create_update", new=AsyncMock(return_value="update-1")
            ) as create_update,
        ):
            result = await updates.write_user_updates(
                updates_model,
                {"sub": POST_OWNER},
                FakeDB(),
            )

        self.assertEqual(result.update_id, "update-1")
        self.assertEqual(create_update.await_args.args[1:], (POST_OWNER, updates_model))

    async def test_create_update_notifies_postgres_with_update_id(self):
        class RecordingDB(FakeDB):
            def __init__(self):
                self.statements = []

            def add(self, row):
                pass

            async def execute(self, statement, params):
                self.statements.append((str(statement), params))

        db = RecordingDB()
        updates_model = updates.updatesModel.model_validate(
            {
                "nickname": "Poster",
                "media": False,
                "text": "A post",
                "categories": ["news"],
            }
        )
        with (
            patch.object(updates, "_refresh_feed_cache", new=AsyncMock()),
            patch.object(
                updates, "_feed_record_state", new=AsyncMock(return_value=None)
            ),
            patch.object(updates, "uuid4", return_value="new-update-id"),
        ):
            update_id = await updates._create_update(db, POST_OWNER, updates_model)

        self.assertEqual(update_id, "new-update-id")
        self.assertEqual(
            db.statements,
            [
                (
                    "SELECT pg_notify('symbiote_update_created', :payload)",
                    {"payload": "new-update-id"},
                )
            ],
        )

    async def test_top_level_comment_notifies_owner_and_mention(self):
        redis = FakeRedis()
        comment = Comment(
            update_id=UPDATE_ID,
            at_user=MENTIONED_USER,
            nickname="Commenter",
            text="A comment",
        )
        with (
            patch.object(updates, "_bump_update", new=AsyncMock(return_value=POST_OWNER)),
            patch.object(updates.update_feed_cache, "append_comment", new=AsyncMock()),
        ):
            result = await updates.comment_to_post(
                comment, {"sub": COMMENTER}, redis, FakeDB()
            )

        self.assertEqual(result.update_id, UPDATE_ID)
        self.assertEqual(
            {key for key, _ in redis.notifications},
            {
                f"notifications:{POST_OWNER}",
                f"notifications:{MENTIONED_USER}",
            },
        )
        for _, notification in redis.notifications:
            self.assertEqual(notification["update_id"], UPDATE_ID)
            self.assertEqual(notification["user_id"], COMMENTER)
        self.assertEqual(
            {
                key.rsplit(":", 1)[1]: notification["mentioned"]
                for key, notification in redis.notifications
            },
            {POST_OWNER: False, MENTIONED_USER: True},
        )

    async def test_reply_notifies_mentioned_user_but_not_post_owner(self):
        redis = FakeRedis()
        comment = Comment(
            update_id=UPDATE_ID,
            reply_to="parent-comment",
            at_user=MENTIONED_USER,
            nickname="Commenter",
            text="A reply",
        )
        with (
            patch.object(updates, "_bump_update", new=AsyncMock(return_value=POST_OWNER)),
            patch.object(
                updates.update_feed_cache,
                "get_comments",
                new=AsyncMock(
                    return_value=[{"comment_id": "parent-comment"}]
                ),
            ),
            patch.object(updates.update_feed_cache, "append_comment", new=AsyncMock()),
        ):
            result = await updates.comment_to_comment(
                comment, {"sub": COMMENTER}, redis, FakeDB()
            )

        self.assertEqual(result.reply_to, "parent-comment")
        self.assertEqual(
            [key for key, _ in redis.notifications],
            [f"notifications:{MENTIONED_USER}"],
        )

    async def test_notifications_route_uses_atomic_read_and_delete_script(self):
        redis = FakeRedis()
        response = Response()

        result = await updates.get_notifications(
            response, {"sub": POST_OWNER}, redis
        )

        self.assertEqual(
            result, {"notifications": [{"type": "comment", "update_id": UPDATE_ID}]}
        )
        script, number_of_keys, key = redis.eval_args
        self.assertEqual(number_of_keys, 1)
        self.assertEqual(key, f"notifications:{POST_OWNER}")
        self.assertIn("LRANGE", script)
        self.assertIn("DEL", script)
        self.assertEqual(response.headers["Cache-Control"], "private, no-store")


if __name__ == "__main__":
    unittest.main()
