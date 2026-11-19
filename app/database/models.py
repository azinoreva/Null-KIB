"""
Portable schema: no dialect imports, integer epoch timestamps, String(36) ids.
Tables are created at startup by init_db's create_all.

Expiry model: `updates`, `messages` and `contact_drops` carry `expires_at`.
Update children (update_views, update_categories) are removed by
ON DELETE CASCADE. Update comments are stored in LMDB and removed by the sweeper.
"""
from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


# PostgreSQL-only deployment uses BIGINT primary keys.
BigPK = BigInteger


class Base(DeclarativeBase):
    pass


# ---------------------------------------------------------------------------
# Indexes replace the Redis lists/sets. Feeds are newest first (seq DESC) and
# only show annotated rows, matching "indexed on annotation" in Redis.
# ---------------------------------------------------------------------------

class Update(Base):
    __tablename__ = "updates"

    seq: Mapped[int] = mapped_column(BigPK, primary_key=True, autoincrement=True)
    update_id: Mapped[str] = mapped_column(String(36), unique=True)
    user_id: Mapped[str] = mapped_column(String(36))  # JWT sub, set at insert
    nickname: Mapped[str] = mapped_column(String(15))
    avatar: Mapped[str] = mapped_column(
        String(100), default="", server_default=""
    )
    text: Mapped[str] = mapped_column(Text)
    media: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")
    hashtag: Mapped[str | None] = mapped_column(String(300), nullable=True)
    annotated: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")
    annotations: Mapped[list | None] = mapped_column(JSON(none_as_null=True), nullable=True)

    # Progress counters (#28). Mutate with `col = col + 1`, never read-modify-write.
    views: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    likes: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    follows: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    dislikes: Mapped[int] = mapped_column(Integer, default=0, server_default="0")

    expires_at: Mapped[int] = mapped_column(Integer, index=True)

    __table_args__ = (
        Index("ix_upd_feed", "annotated", "seq"),
        Index("ix_upd_tag", "annotated", "hashtag", "seq"),
        Index("ix_upd_user", "user_id", "seq"),
    )


class UpdateCategory(Base):
    """Every category a post was tagged with, one row per tag.

    A post can belong to several categories; the feed matches the user's
    interests with an EXISTS probe here instead of equality on a single
    column, so a post's second or third tag is never invisible to the filter.
    """

    __tablename__ = "update_categories"

    update_id: Mapped[str] = mapped_column(
        ForeignKey("updates.update_id", ondelete="CASCADE"), primary_key=True
    )
    category: Mapped[str] = mapped_column(String(32), primary_key=True)

    __table_args__ = (Index("ix_updcats_cat", "category"),)


class UpdateView(Base):
    """Composite PK is the 'count a view once' guard, and liked/disliked are
    the caller's one vote: a user's like or dislike lands at most once per
    update (see mark_update_read). The two are mutually exclusive -- voting
    the other way moves the vote, it never stacks."""

    __tablename__ = "update_views"

    update_id: Mapped[str] = mapped_column(
        ForeignKey("updates.update_id", ondelete="CASCADE"), primary_key=True
    )
    user_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    liked: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")
    disliked: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")


class ReportPost(Base):
    """Report post so that the admin can see reported posts"""

    __tablename__ = "reported_posts"

    update_id: Mapped[str] = mapped_column(
        ForeignKey("updates.update_id", ondelete="CASCADE"), primary_key=True
    )
    reporter: Mapped[str] = mapped_column(String(40), primary_key=True)
    category: Mapped[str] = mapped_column(String(100))
    report: Mapped[str | None] = mapped_column(String(100), nullable=True)


class BannedUser(Base):
    """Ban list. The DB row is the durable record; a Redis set mirrors the
    user_ids so passport checks can bounce with a single SISMEMBER
    (see app.utility.bans)."""

    __tablename__ = "banned_users"

    user_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    reason: Mapped[str | None] = mapped_column(String(200), nullable=True)
    banned_by: Mapped[str] = mapped_column(String(64))
    banned_at: Mapped[int] = mapped_column(Integer)


class InvitePin(Base):
    """Invite pins: what lets a new account through server-entry on a private
    server (checked in app.utility.invite_pins, validated by /auth/server-entry).

    Two kinds:
      - "permanent": the standing invite. Creating a new one revokes the old,
        so "until changed" means at most one is live at a time.
      - "single_use": one redemption, then dead. Optionally expires.

    Only the SHA-256 hash of the 8-character alphanumeric pin is stored, so a
    database dump never hands out a working pin."""

    __tablename__ = "invite_pins"

    pin_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    pin_hash: Mapped[str] = mapped_column(String(64), index=True)
    kind: Mapped[str] = mapped_column(String(20))  # "permanent" | "single_use"
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[int] = mapped_column(Integer)
    expires_at: Mapped[int | None] = mapped_column(Integer, nullable=True)
    used_by: Mapped[str | None] = mapped_column(String(36), nullable=True)
    used_at: Mapped[int | None] = mapped_column(Integer, nullable=True)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")


class Message(Base):
    """One buffered direct message, popped by GET /api/messages.

    Columns mirror `app.models.messages.MessageEmit`. The (recipient_id,
    sender_id, message_id) triple makes a client resend idempotent instead of
    double-delivering; rows leave either via download or the sweeper.
    """

    __tablename__ = "messages"

    seq: Mapped[int] = mapped_column(BigPK, primary_key=True, autoincrement=True)
    recipient_id: Mapped[str] = mapped_column(String(36))
    sender_id: Mapped[str] = mapped_column(String(36))
    username: Mapped[str] = mapped_column(String(20))
    avatar: Mapped[str | None] = mapped_column(String(50), nullable=True)
    message_id: Mapped[int] = mapped_column(Integer)
    message: Mapped[str] = mapped_column(String(300))
    timestamp: Mapped[int] = mapped_column(Integer)
    server_id: Mapped[str] = mapped_column(String(64))
    expires_at: Mapped[int] = mapped_column(Integer, index=True)

    __table_args__ = (
        UniqueConstraint(
            "recipient_id", "sender_id", "message_id", name="uq_msg_recipient_sender_message"
        ),
        Index("ix_messages_recipient_seq", "recipient_id", "seq"),
    )


class ContactDrop(Base):
    """A contact dropped straight into a recipient's inbox (POST /api/drop_contact,
    popped by POST /api/check_contact).

    The unique pair (recipient_id, sender_id) preserves the old inbox-hash
    semantics: a sender re-dropping overwrites their previous drop.
    """

    __tablename__ = "contact_drops"

    id: Mapped[int] = mapped_column(BigPK, primary_key=True, autoincrement=True)
    recipient_id: Mapped[str] = mapped_column(String(36), index=True)
    sender_id: Mapped[str] = mapped_column(String(36))
    username: Mapped[str] = mapped_column(String(50))
    title: Mapped[str] = mapped_column(String(100))
    bio: Mapped[str] = mapped_column(String(500))
    public_key: Mapped[str] = mapped_column(String(128))
    avatar: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    date_created: Mapped[int] = mapped_column(Integer)
    expires_at: Mapped[int] = mapped_column(Integer, index=True)

    __table_args__ = (
        UniqueConstraint(
            "recipient_id", "sender_id", name="uq_contact_drop_recipient_sender"
        ),
    )

