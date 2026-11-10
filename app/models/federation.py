from __future__ import annotations

from pydantic import BaseModel, Field, field_validator

from app.models.messages import MessageEmit, Recipients


class PeerServer(BaseModel):
    """
    The only three things one server needs in order to talk to another.

    Kept separate from `app.models.server.Server` on purpose: that model backs
    the user-facing `GET /api/servers`, so adding a key to it would publish
    every server's public key to every signed-in user. This one is what gets
    served publicly and what gets cached in Redis, and it carries nothing but
    addressing plus the key needed to verify a peer's signature.
    """

    serverId: str = Field(..., max_length=64, min_length=1)
    serverUrl: str = Field(..., max_length=150)
    publicKey: str = Field(..., max_length=2048)

    @field_validator("serverUrl")
    @classmethod
    def _http_url(cls, v: str) -> str:
        if not v.startswith(("http://", "https://")):
            raise ValueError("serverUrl must be an absolute http(s) URL")
        return v.rstrip("/")

    @field_validator("serverId")
    @classmethod
    def _no_padding(cls, v: str) -> str:
        if v != v.strip():
            raise ValueError("serverId must not have surrounding whitespace")
        return v


class ServerList(BaseModel):
    servers: list[PeerServer] = Field(default_factory=list)


class FederationEnvelope(BaseModel):
    """
    What actually crosses the wire between two servers.

    Envelopes carry no signature: the channel was authenticated at handshake
    time (coordinator token + challenge signature) and every frame of that
    socket is bound to the pinned peer, so the per-frame cost is a sender-id
    comparison, not a signature check.

    `signing_payload` stays here for compatibility with any peer that still
    signs envelopes REST-side.
    """

    senderId: str = Field(..., max_length=64)
    message: MessageEmit
    recipients: list[Recipients] = Field(..., max_length=1000)
    timestamp: int
    nonce: str = Field(..., max_length=64)
    signature: str = Field("", max_length=256)

    def signing_payload(self) -> dict:
        """
        The exact structure the signature is computed over.

        `recipients` is inside the signed set on purpose. `MessageEmit` carries
        no recipient list, so a forwarder could otherwise rewrite who a
        message is for without breaking the signature.
        """
        return {
            "senderId": self.senderId,
            "message": self.message.model_dump(mode="json"),
            "recipients": [r.model_dump(mode="json") for r in self.recipients],
            "timestamp": self.timestamp,
            "nonce": self.nonce,
        }
