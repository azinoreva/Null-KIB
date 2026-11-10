"""
Portable schema: no dialect imports, integer epoch timestamps, String(36) ids.
Tables are created at startup by init_db's create_all.

Expiry model: only `updates` and `message_bodies` carry `expires_at`. Their
children (comments, update_views, update_categories, inbox) are removed by
ON DELETE CASCADE, so the sweeper needs two DELETE statements in total.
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


class MessageBody(Base):
    __tablename__ = "message_bodies"

    # Server-generated. The client-supplied messageId is NOT unique across
    # senders, so it must never be the key of a shared row.
    body_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    payload: Mapped[str] = mapped_column(Text)
    expires_at: Mapped[int] = mapped_column(Integer, index=True)


class Inbox(Base):
    __tablename__ = "inbox"

    seq: Mapped[int] = mapped_column(BigPK, primary_key=True, autoincrement=True)
    recipient_id: Mapped[str] = mapped_column(String(36))
    message_id: Mapped[str] = mapped_column(String(36))
    body_id: Mapped[str] = mapped_column(
        ForeignKey("message_bodies.body_id", ondelete="CASCADE"), index=True
    )

    __table_args__ = (
        UniqueConstraint("recipient_id", "message_id", name="uq_inbox_recipient_message"),
        Index("ix_inbox_recipient_seq", "recipient_id", "seq"),
    )


# ---------------------------------------------------------------------------
# Federation peers 
# ---------------------------------------------------------------------------

class Peer(Base):
    __tablename__ = "peers"

    server_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    server_url: Mapped[str] = mapped_column(String(150))
    public_key: Mapped[str] = mapped_column(String(2048))
    last_seen: Mapped[int] = mapped_column(Integer)


class FederationOutbox(Base):
    """Remote messages waiting for a live link to their home server.

    Written BEFORE any connection is prepared (`relay.deliver`), so a slow
    handshake or a coordinator outage costs latency, never the message. Rows
    drain over the websocket as soon as a link is open and the relay sweeper
    retries what is left until the attempt cap.
    """
    __tablename__ = "federation_outbox"

    seq: Mapped[int] = mapped_column(BigPK, primary_key=True, autoincrement=True)
    envelope: Mapped[str] = mapped_column(Text)  # signed FederationEnvelope JSON
    target_server_id: Mapped[str] = mapped_column(String(64), index=True)
    created_at: Mapped[int] = mapped_column(Integer)
    attempts: Mapped[int] = mapped_column(Integer, default=0, server_default="0")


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
        String(5000), default="", server_default=""
    )
    text: Mapped[str] = mapped_column(Text)
    media: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")
    hashtag: Mapped[str | None] = mapped_column(String(300), nullable=True)
    annotated: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")
    annotations: Mapped[list | None] = mapped_column(JSON(none_as_null=True), nullable=True)
    safety: Mapped[list | None] = mapped_column(JSON(none_as_null=True), nullable=True)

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


class Comment(Base):
    __tablename__ = "comments"

    seq: Mapped[int] = mapped_column(BigPK, primary_key=True, autoincrement=True)
    comment_id: Mapped[str] = mapped_column(String(36), unique=True)
    update_id: Mapped[str] = mapped_column(
        ForeignKey("updates.update_id", ondelete="CASCADE"), index=True
    )
    reply_to: Mapped[str | None] = mapped_column(String(36), nullable=True)
    at_user: Mapped[str | None] = mapped_column(String(100), nullable=True)
    user_id: Mapped[str] = mapped_column(String(36))
    media: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")
    nickname: Mapped[str | None] = mapped_column(String(40), nullable=True)
    avatar: Mapped[str] = mapped_column(
        String(5000), default="", server_default=""
    )
    text: Mapped[str] = mapped_column(Text)


class UpdateView(Base):
    """Composite PK is the 'count a view once' guard."""

    __tablename__ = "update_views"

    update_id: Mapped[str] = mapped_column(
        ForeignKey("updates.update_id", ondelete="CASCADE"), primary_key=True
    )
    user_id: Mapped[str] = mapped_column(String(36), primary_key=True)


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