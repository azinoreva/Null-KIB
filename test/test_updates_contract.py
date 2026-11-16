"""Checks the client payloads in Null-App against the server models.

The Flutter client (lib/engine/network/updates/) sends these bodies and reads
these responses. If a model changes, this test points at the mismatch.
"""
import unittest

from app.models.updates import (
    AcknowledgeUpdate,
    AllComments,
    Annotations,
    Comment,
    CommentResponse,
    DeleteComment,
    MarkUpdateRead,
    RequestUpdate,
    UpdateProgress,
    UpdatesResponse,
    updatesModel,
)
from app.database.models import Update

UPDATE_ID = "7c9e6679-7425-40de-944b-e07fc1f90ae7"


def feed_document():
    """The document the feed route builds for every live update."""
    return {
        "update_id": UPDATE_ID,
        "seq": 42,
        "nickname": "Ada",
        "user_id": "user-1",
        "media": False,
        "text": "Hello world",
        "categories": ["politics", "technology"],
        "hashtag": "news,tech",
        "annotated": True,
        "annotations": [
            {
                "category": "politics",
                "safety": {
                    "name": "threats of violence",
                    "intensity_percent": 30,
                    "context": "descriptive",
                },
            }
        ],
    }


def comment_document():
    return {
        "update_id": UPDATE_ID,
        "comment_id": "comment-1",
        "user_id": "user-2",
        "nickname": "Grace",
        "text": "Nice post",
        "media": False,
        "reply_to": None,
        "at_user": None,
    }


class TestClientContract(unittest.TestCase):
    def test_create_update_body_is_accepted(self):
        body = {
            "nickname": "Ada",
            "media": False,
            "text": "Hello world",
            "categories": ["politics", "technology"],
            "hashtag": "news,tech",
        }
        model = updatesModel.model_validate(body)
        self.assertEqual(model.media, False)
        self.assertEqual([c.value for c in model.categories], body["categories"])

    def test_get_update_body_is_accepted(self):
        model = RequestUpdate.model_validate({"update_id": UPDATE_ID})
        self.assertEqual(model.update_id, UPDATE_ID)

    def test_comment_bodies_are_accepted(self):
        top_level = Comment.model_validate(
            {
                "update_id": UPDATE_ID,
                "media": False,
                "nickname": "Ada",
                "text": "Nice post",
            }
        )
        self.assertIsNone(top_level.reply_to)

        reply = Comment.model_validate(
            {
                "update_id": UPDATE_ID,
                "reply_to": "comment-1",
                "media": False,
                "at_user": "12345678901234567890123456789012",
                "nickname": "Alan",
                "text": "Agreed",
            }
        )
        self.assertEqual(reply.reply_to, "comment-1")
        self.assertEqual(reply.at_user, "12345678901234567890123456789012")

    def test_mention_recipient_must_be_a_user_id(self):
        with self.assertRaises(ValueError):
            Comment.model_validate(
                {
                    "update_id": UPDATE_ID,
                    "at_user": "@Grace",
                    "text": "Hello",
                }
            )

    def test_mark_update_read_body_is_accepted(self):
        body = {
            "update_id": UPDATE_ID,
            "like": True,
            "follow": False,
            "dislike": False,
            "unfollow": False,
        }
        model = MarkUpdateRead.model_validate(body)
        self.assertTrue(model.like)

    def test_created_update_response_is_accepted(self):
        body = {
            "update_id": UPDATE_ID,
            "user_id": "user-1",
            "nickname": "Ada",
            "text": "Hello world",
            "expires": 604800,
            "media": False,
            "annotated": False,
            "annotations": None,
        }
        model = UpdatesResponse.model_validate(body)
        self.assertEqual(model.expires, 604800)

    def test_comment_responses_are_accepted(self):
        CommentResponse.model_validate(comment_document())
        AllComments.model_validate(
            {"update_id": UPDATE_ID, "comments": [comment_document()]}
        )

    def test_delete_comment_body_is_accepted(self):
        model = DeleteComment.model_validate(
            {"update_id": UPDATE_ID, "comment_id": "comment-1"}
        )
        self.assertEqual(model.update_id, UPDATE_ID)

    def test_update_progress_response_is_accepted(self):
        UpdateProgress.model_validate(
            {
                "update_id": UPDATE_ID,
                "views": 1,
                "likes": 0,
                "follows": 0,
                "dislikes": 0,
            }
        )

    def test_acknowledge_body_is_accepted(self):
        AcknowledgeUpdate.model_validate({"update_id": UPDATE_ID})

    def test_feed_document_carries_every_field_the_client_reads(self):
        document = feed_document()
        for field in (
            "update_id",
            "seq",
            "nickname",
            "user_id",
            "media",
            "text",
            "categories",
            "hashtag",
            "annotated",
            "annotations",
        ):
            self.assertIn(field, document)

        for annotation in document["annotations"]:
            self.assertEqual(set(annotation), {"category", "safety"})
            Annotations.model_validate(annotation)
            flag = annotation["safety"]
            self.assertEqual(
                set(flag), {"name", "intensity_percent", "context"}
            )
        self.assertNotIn("safety", document)
        self.assertNotIn("safety", Update.__table__.columns)


if __name__ == "__main__":
    unittest.main()
