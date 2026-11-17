import asyncio
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException
from botocore.exceptions import ClientError
from app.routes import media


class Result:
    def __init__(self, rows=None, row=None):
        self._rows = rows or []
        self._row = row
        self.rowcount = 1
    def scalars(self):
        return iter(self._rows)
    def scalar_one_or_none(self):
        return self._row
    def scalar_one(self):
        return self._row


class FakeDB:
    def __init__(self, rows=None, current=None):
        self.rows = rows or []
        self.current = current
        self.calls = 0
        self.added = []
        self.commits = 0
    async def execute(self, _statement):
        self.calls += 1
        if self.calls == 1:
            return Result(rows=self.rows)
        return Result(row=self.current)
    async def get(self, _model, _key):
        return self.current
    def add(self, row):
        self.added.append(row)
        self.current = row
    async def flush(self):
        pass
    async def commit(self):
        self.commits += 1


class FakeS3:
    def __init__(self, size=None, error=None):
        self.size, self.error = size, error
        self.delete_error = None
        self.calls = []
    def head_object(self, **kwargs):
        self.calls.append(("head", kwargs))
        if self.error:
            raise self.error
        return {"ContentLength": self.size}
    def delete_object(self, **kwargs):
        self.calls.append(("delete", kwargs))
        if self.delete_error:
            raise self.delete_error
    def generate_presigned_url(self, method, Params, ExpiresIn):
        self.calls.append((method, ExpiresIn))
        return f"signed:{method}:{ExpiresIn}"


class MediaTests(unittest.IsolatedAsyncioTestCase):
    async def test_upload_and_delete_url_expiries(self):
        db, s3 = FakeDB(), FakeS3()
        with patch.object(media, "allow_upload", new=AsyncMock(return_value=True)), \
             patch.object(media, "_advance_quota_counter", new=AsyncMock()), \
             patch.object(media, "_storage", return_value=s3), \
             patch.object(media, "_bucket", return_value="bucket"):
            result = await media.authorize_upload(
                media.UploadRequest(media_type="image", declared_size=128),
                {"sub": "user"}, db, object()
            )
        self.assertEqual(result["upload_expires_at"] - db.added[0].created_at, 3600)
        self.assertEqual(result["delete_expires_at"] - db.added[0].created_at, 7 * 86400)
        self.assertEqual([call[1] for call in s3.calls], [3600, 7 * 86400])
        self.assertEqual(db.added[0].recorded_size, 128)
        self.assertIsNone(db.added[0].actual_size)

    async def test_head_object_updates_actual_size(self):
        row = SimpleNamespace(object_id="id", user_id="user", object_key="u/k", status="pending", created_at=1, authorized_maximum=100, recorded_size=30, actual_size=None, violation=False, cleanup_attempts=0)
        db, s3 = FakeDB(rows=[row], current=row), FakeS3(size=130)
        with patch.object(media, "_storage", return_value=s3), patch.object(media, "_bucket", return_value="bucket"):
            await media.verify_pending_batch(db)
        self.assertEqual(row.status, "available")
        self.assertEqual(row.recorded_size, 130)
        self.assertEqual(row.actual_size, 130)
        self.assertFalse(row.violation)

    async def test_oversized_object_is_rejected_and_deleted(self):
        row = SimpleNamespace(object_id="id", user_id="user", object_key="u/k", status="pending", created_at=1, authorized_maximum=100, recorded_size=30, actual_size=None, violation=False, cleanup_attempts=0)
        db, s3 = FakeDB(rows=[row], current=row), FakeS3(size=131)
        with patch.object(media, "_storage", return_value=s3), patch.object(media, "_bucket", return_value="bucket"):
            await media.verify_pending_batch(db)
        self.assertTrue(row.violation)
        self.assertEqual(row.actual_size, 131)
        self.assertIn(("delete", {"Bucket": "bucket", "Key": "u/k"}), s3.calls)

    async def test_missing_object_remains_pending(self):
        error = ClientError({"Error": {"Code": "404"}}, "HeadObject")
        row = SimpleNamespace(object_id="id", user_id="user", object_key="u/k", status="pending", created_at=1, upload_expires_at=int(media.time.time()) + 60, authorized_maximum=100, recorded_size=30, actual_size=None, violation=False, cleanup_attempts=0)
        db, s3 = FakeDB(rows=[row]), FakeS3(error=error)
        with patch.object(media, "_storage", return_value=s3), patch.object(media, "_bucket", return_value="bucket"):
            await media.verify_pending_batch(db)
        self.assertEqual(row.status, "pending")
        self.assertEqual(len(s3.calls), 1)

    async def test_never_uploaded_expiry_zeroes_recorded_size(self):
        error = ClientError({"Error": {"Code": "404"}}, "HeadObject")
        row = SimpleNamespace(object_id="id", user_id="user", object_key="u/k", status="pending", created_at=1, upload_expires_at=int(media.time.time()) - 10, authorized_maximum=100, recorded_size=30, actual_size=None, violation=False, cleanup_attempts=0)
        db, s3 = FakeDB(rows=[row], current=row), FakeS3(error=error)
        with patch.object(media, "_storage", return_value=s3), patch.object(media, "_bucket", return_value="bucket"):
            await media.verify_pending_batch(db)
        self.assertEqual(row.status, "expired")
        self.assertEqual(row.recorded_size, 0)

    async def test_download_head_verifies_and_updates_before_signing(self):
        row = SimpleNamespace(object_id="id", user_id="user", object_key="u/k", status="pending", created_at=1, retention_expires_at=9999999999, authorized_maximum=100, recorded_size=40, actual_size=None)
        db, s3 = FakeDB(current=row), FakeS3(size=90)
        with patch.object(media, "_storage", return_value=s3), patch.object(media, "_bucket", return_value="bucket"):
            result = await media.authorize_download("id", {"sub": "user"}, db)
        self.assertTrue(result["download_url"].startswith("signed:get_object:"))
        self.assertEqual(s3.calls[0][0], "head")
        self.assertEqual(s3.calls[1][0], "get_object")
        self.assertEqual(db.commits, 1)

    async def test_download_rejects_and_deletes_oversized_object(self):
        row = SimpleNamespace(object_id="id", user_id="user", object_key="u/k", status="pending", created_at=1, retention_expires_at=9999999999, authorized_maximum=100, recorded_size=40, actual_size=None, cleanup_attempts=0)
        db, s3 = FakeDB(current=row), FakeS3(size=131)
        with patch.object(media, "_storage", return_value=s3), patch.object(media, "_bucket", return_value="bucket"):
            with self.assertRaises(HTTPException) as error:
                await media.authorize_download("id", {"sub": "user"}, db)
        self.assertEqual(error.exception.status_code, 413)
        self.assertEqual(s3.calls[0][0], "head")
        self.assertEqual(s3.calls[1][0], "delete")



    async def test_rate_limit_includes_retry_after(self):
        redis = SimpleNamespace(ttl=AsyncMock(return_value=240))
        with patch.object(media, "allow_upload", new=AsyncMock(return_value=False)):
            with self.assertRaises(HTTPException) as error:
                await media.authorize_upload(
                    media.UploadRequest(media_type="image", declared_size=128),
                    {"sub": "user"}, FakeDB(), redis
                )
        self.assertEqual(error.exception.status_code, 429)
        self.assertEqual(error.exception.headers["Retry-After"], "240")

    async def test_daily_quota_exceeded_blocks_until_midnight(self):
        state = SimpleNamespace(user_id="user", issued_count=5, blocked_until=0, last_issued_at=0)
        class QuotaDB(FakeDB):
            async def execute(self, _statement):
                self.calls += 1
                return Result(row=state)
            async def scalar(self, _statement):
                # The daily recorded-size sum, including this request.
                return 1024**3 + 1
        db = QuotaDB()
        with self.assertRaises(HTTPException) as error:
            await media._advance_quota_counter(db, "user")
        self.assertEqual(error.exception.status_code, 429)
        self.assertGreater(state.blocked_until, int(media.time.time()))
        self.assertLessEqual(state.blocked_until - int(media.time.time()), 86400)

    async def test_daily_quota_under_limit_passes(self):
        state = SimpleNamespace(user_id="user", issued_count=1, blocked_until=0, last_issued_at=0)
        class QuotaDB(FakeDB):
            async def execute(self, _statement):
                return Result(row=state)
            async def scalar(self, _statement):
                return 1024**3 - 1
        await media._advance_quota_counter(QuotaDB(), "user")
        self.assertEqual(state.blocked_until, 0)

    async def test_delete_permission_is_owner_scoped(self):
        row = SimpleNamespace(user_id="someone-else", status="available")
        with self.assertRaises(HTTPException) as error:
            await media.delete_media("id", {"sub": "user"}, FakeDB(current=row))
        self.assertEqual(error.exception.status_code, 404)

    async def test_two_hour_backoff_returns_retry_after(self):
        state = SimpleNamespace(user_id="user", issued_count=1, blocked_until=0, last_issued_at=int(media.time.time()) - 30)
        class BackoffDB(FakeDB):
            async def execute(self, _statement):
                return Result(row=state)
            async def scalar(self, _statement):
                return 2  # the flushed new request plus one previous authorization
        with patch("app.database.db.engine", SimpleNamespace(dialect=SimpleNamespace(name="sqlite"))):
            with self.assertRaises(HTTPException) as error:
                await media._advance_quota_counter(BackoffDB(), "user")
        self.assertEqual(error.exception.status_code, 429)
        self.assertGreaterEqual(int(error.exception.headers["Retry-After"]), 89)

    async def test_oversized_cleanup_failure_stays_unavailable_for_retry(self):
        row = SimpleNamespace(object_id="id", user_id="user", object_key="u/k", status="pending", created_at=1, authorized_maximum=100, recorded_size=30, actual_size=None, violation=False, cleanup_attempts=0)
        db, s3 = FakeDB(rows=[row], current=row), FakeS3(size=131)
        s3.delete_error = RuntimeError("temporary storage failure")
        with patch.object(media, "_storage", return_value=s3), patch.object(media, "_bucket", return_value="bucket"):
            await media.verify_pending_batch(db)
        self.assertEqual(row.status, "delete_pending")
        self.assertTrue(row.violation)
        self.assertEqual(row.actual_size, 131)

if __name__ == "__main__":
    unittest.main()
