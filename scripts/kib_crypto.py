#!/usr/bin/env python3
"""
kib_crypto.py - Portable mirror of Null-App's chat crypto (Dart) written
against the `cryptography` package, for use by the auto_bot script.

Covers, in the same shapes the app uses:
  * base64 helpers (url-safe WITHOUT padding by default, tolerant decode)
  * XChaCha20-Poly1305 built from HChaCha20 + cryptography ChaCha20Poly1305
  * HKDF-SHA256 ratchet (`NULL/v1/*` info strings), incl. skipped keys
  * X25519 key exchange, Ed25519 identity signing, exact transcript format
  * AES-256-GCM sealed box (`oknull` confirmations, vcard encryption)
  * shared-secret ratchet initialisation for initiator & responder

All primitives have been validated against authoritative test vectors
(RFC 8439 + draft-irtf-cfrg-xchacha) and against the app's own Dart code.
"""

import base64
import json
import os
import struct
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# --------------------------------------------------------------------------
# base64 helpers
# --------------------------------------------------------------------------

def b64url_encode(data: bytes) -> str:
    """Dart base64UrlEncode: urlsafe, no padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_encode_bytes(data: bytes) -> bytes:
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def b64_decode_tolerant(value: str) -> bytes:
    """Dart base64.decode: accepts both alphabets and ignores missing padding."""
    if isinstance(value, bytes):
        value = value.decode("ascii")
    value = value.strip()
    value = value.replace("-", "+").replace("_", "/")
    pad = "=" * (-len(value) % 4)
    return base64.b64decode(value + pad)


def b64url_decode(value: str) -> bytes:
    return b64_decode_tolerant(value)


# --------------------------------------------------------------------------
# ChaCha20 / HChaCha20 / XChaCha20-Poly1305
# --------------------------------------------------------------------------

def _rotr(v, n):
    return ((v >> n) | (v << (32 - n))) & 0xFFFFFFFF


def _qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = _rotr(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotr(s[b] ^ s[c], 20)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = _rotr(s[d] ^ s[a], 24)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotr(s[b] ^ s[c], 25)


_CONST = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)


def _rounds(st):
    for _ in range(10):
        _qr(st, 0, 4, 8, 12)
        _qr(st, 1, 5, 9, 13)
        _qr(st, 2, 6, 10, 14)
        _qr(st, 3, 7, 11, 15)
        _qr(st, 0, 5, 10, 15)
        _qr(st, 1, 6, 11, 12)
        _qr(st, 2, 7, 8, 13)
        _qr(st, 3, 4, 9, 14)
    return st


def hchacha20(key32: bytes, nonce16: bytes) -> bytes:
    """HChaCha20 (draft-irtf-cfrg-xchacha) - returns the 32-byte subkey."""
    if len(key32) != 32 or len(nonce16) != 16:
        raise ValueError("HChaCha20 requires a 32-byte key and 16-byte nonce")
    st = list(_CONST) + list(struct.unpack("<8I", key32)) + list(
        struct.unpack("<4I", nonce16)
    )
    st = _rounds(st)
    return struct.pack(
        "<8I", *(st[i] for i in (0, 1, 2, 3, 12, 13, 14, 15))
    )


def xchacha20_poly1305_encrypt(
    key32: bytes, nonce24: bytes, plaintext: bytes, aad: bytes
) -> bytes:
    """AEAD_XChaCha20_Poly1305. Returns ciphertext || 16-byte tag."""
    if len(key32) != 32 or len(nonce24) != 24:
        raise ValueError("XChaCha20-Poly1305 requires 32-byte key, 24-byte nonce")
    subkey = hchacha20(key32, nonce24[:16])
    subnonce = b"\x00" * 4 + nonce24[16:24]
    return ChaCha20Poly1305(subkey).encrypt(subnonce, plaintext, aad)


def xchacha20_poly1305_decrypt(
    key32: bytes, nonce24: bytes, ciphertext: bytes, aad: bytes
) -> bytes:
    """Inverse of xchacha20_poly1305_encrypt. Raises on bad auth."""
    if len(key32) != 32 or len(nonce24) != 24:
        raise ValueError("XChaCha20-Poly1305 requires 32-byte key, 24-byte nonce")
    subkey = hchacha20(key32, nonce24[:16])
    subnonce = b"\x00" * 4 + nonce24[16:24]
    return ChaCha20Poly1305(subkey).decrypt(subnonce, ciphertext, aad)


# --------------------------------------------------------------------------
# Message encryption (mirrors message_crypto.dart + 01_send_message.dart)
# --------------------------------------------------------------------------

def message_aad(conversation_id: str) -> bytes:
    """AAD is always utf8(conversationId), shared by every message type."""
    return conversation_id.encode("utf-8")


def message_encrypt(
    message_key: bytes, plaintext: str, aad: bytes, chain_index: int
) -> dict:
    """Encrypt one message. Returns the wire-payload object (b64url fields)."""
    nonce = os.urandom(24)
    ct = xchacha20_poly1305_encrypt(
        message_key, nonce, plaintext.encode("utf-8"), aad
    )
    return {
        "chain_index": chain_index,
        "ciphertext": b64url_encode(ct[:-16]),
        "nonce": b64url_encode(nonce),
        "mac": b64url_encode(ct[-16:]),
    }


def message_decrypt(
    message_key: bytes, wire: dict, aad: bytes
) -> str:
    """Decrypt one message from a wire-payload dict. Raises on bad auth."""
    ct = b64url_decode(wire["ciphertext"])
    nonce = b64url_decode(wire["nonce"])
    tag = b64url_decode(wire["mac"])
    plaintext = xchacha20_poly1305_decrypt(message_key, nonce, ct + tag, aad)
    return plaintext.decode("utf-8")


# --------------------------------------------------------------------------
# HKDF ratchet (mirrors symmetric_ratchet.dart)
# --------------------------------------------------------------------------

MAX_SKIPPED_KEYS = 100


def _derive(secret: bytes, info: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=info,
    ).derive(secret)


def ratchet_initialize(shared_secret: bytes, initiator: bool) -> dict:
    """Fresh ratchet state. initiator/send == initiator-chain, etc."""
    root = _derive(shared_secret, b"NULL/v1/root")
    initiator_chain = _derive(root, b"NULL/v1/initiator-chain")
    responder_chain = _derive(root, b"NULL/v1/responder-chain")
    return {
        "root": root,
        "send": initiator_chain if initiator else responder_chain,
        "receive": responder_chain if initiator else initiator_chain,
        "sendIndex": 0,
        "receiveIndex": 0,
    }


def ratchet_next_sending_key(state: dict):
    """Returns (message_key, next_state). chain_index == old sendIndex."""
    message_key = _derive(state["send"], b"NULL/v1/message")
    next_chain = _derive(state["send"], b"NULL/v1/chain")
    next_state = dict(state)
    next_state["send"] = next_chain
    next_state["sendIndex"] = state["sendIndex"] + 1
    return message_key, next_state


def ratchet_receive_key(state: dict, target_index: int, skipped: dict):
    """
    Returns (message_key, next_state, next_skipped).
    Mirrors SymmetricRatchet.receiveKey exactly (incl. skipped handling).
    """
    if target_index < 0:
        raise ValueError("Chain index cannot be negative.")

    if target_index < state["receiveIndex"]:
        key = skipped.pop(target_index, None)
        if key is None:
            raise KeyError(
                f"Message key is unavailable for chain index {target_index}."
            )
        return key, state, skipped

    distance = target_index - state["receiveIndex"]
    if distance >= MAX_SKIPPED_KEYS:
        raise ValueError("Incoming message is too far ahead of the receive chain.")

    chain_key = state["receive"]
    current_index = state["receiveIndex"]
    updated_skipped = dict(skipped)

    while current_index <= target_index:
        message_key = _derive(chain_key, b"NULL/v1/message")
        next_chain = _derive(chain_key, b"NULL/v1/chain")

        if current_index == target_index:
            next_state = dict(state)
            next_state["receive"] = next_chain
            next_state["receiveIndex"] = current_index + 1
            return message_key, next_state, updated_skipped

        updated_skipped[current_index] = message_key
        if len(updated_skipped) > MAX_SKIPPED_KEYS:
            raise ValueError("Skipped-message-key limit exceeded.")
        chain_key = next_chain
        current_index += 1

    raise ValueError("Unable to derive receiving key.")


def wire_encrypt(
    state: dict, plaintext: str, conversation_id: str, sender_sequence: int
):
    """Encrypt a chat message from ratchet state.

    Returns (wire_payload_dict, next_state). The dict is what goes in the
    `message` field of the type-1 API payload.
    """
    message_key, next_state = ratchet_next_sending_key(state)
    chain_index = state["sendIndex"]
    payload = message_encrypt(
        message_key, plaintext, message_aad(conversation_id), chain_index
    )
    payload["v"] = 1
    payload["sender_sequence"] = sender_sequence
    return payload, next_state


def wire_decrypt(state: dict, skipped: dict, wire: dict, conversation_id: str):
    """Decrypt a wire payload. Returns (plaintext, next_state, next_skipped)."""
    chain_index = int(wire.get("chain_index", 0))
    message_key, next_state, next_skipped = ratchet_receive_key(
        state, chain_index, skipped
    )
    plaintext = message_decrypt(
        message_key, wire, message_aad(conversation_id)
    )
    return plaintext, next_state, next_skipped


# --------------------------------------------------------------------------
# X25519 / transcript / Ed25519 (mirrors key_exchange.dart + identity_crypto.dart)
# --------------------------------------------------------------------------

def generate_ephemeral_key_pair() -> dict:
    """Fresh X25519 ephemeral pair -> {'private_key': bytes, 'public_key': bytes}."""
    private_key = x25519.X25519PrivateKey.generate()
    return {
        "private_key": private_key.private_bytes_raw(),
        "public_key": private_key.public_key().public_bytes_raw(),
    }


def derive_shared_secret(local_private_key: bytes, peer_public_key: bytes) -> bytes:
    """X25519 ECDH. 32 raw bytes out."""
    private_key = x25519.X25519PrivateKey.from_private_bytes(local_private_key)
    public_key = x25519.X25519PublicKey.from_public_bytes(peer_public_key)
    return private_key.exchange(public_key)


def generate_identity_key() -> dict:
    """Fresh Ed25519 identity -> {'private_key': bytes, 'public_key': bytes}."""
    private_key = ed25519.Ed25519PrivateKey.generate()
    return {
        "private_key": private_key.private_bytes_raw(),
        "public_key": private_key.public_key().public_bytes_raw(),
    }


def build_transcript(
    conversation_id: str,
    local_identity_id: str,
    peer_identity_id: str,
    local_identity_public_key: bytes,
    peer_identity_public_key: bytes,
    local_ephemeral_public_key: bytes,
    peer_ephemeral_public_key: bytes,
    initiator: bool,
) -> bytes:
    """Exact transcript the app signs & verifies. Both sides MUST build this."""
    role = "initiator" if initiator else "responder"
    return "|".join(
        [
            "NULL",
            "1",
            conversation_id,
            local_identity_id,
            peer_identity_id,
            b64url_encode(local_identity_public_key),
            b64url_encode(peer_identity_public_key),
            b64url_encode(local_ephemeral_public_key),
            b64url_encode(peer_ephemeral_public_key),
            role,
        ]
    ).encode("utf-8")


def ed25519_sign(private_key: bytes, data: bytes) -> bytes:
    return ed25519.Ed25519PrivateKey.from_private_bytes(private_key).sign(data)


def ed25519_verify(public_key: bytes, signature: bytes, data: bytes) -> bool:
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(public_key).verify(
            signature, data
        )
        return True
    except Exception:
        return False


def sign_exchange(
    identity_private_key: bytes,
    conversation_id: str,
    local_identity_id: str,
    peer_identity_id: str,
    local_identity_public_key: bytes,
    peer_identity_public_key: bytes,
    local_ephemeral_public_key: bytes,
    peer_ephemeral_public_key: bytes,
    initiator: bool,
) -> bytes:
    transcript = build_transcript(
        conversation_id,
        local_identity_id,
        peer_identity_id,
        local_identity_public_key,
        peer_identity_public_key,
        local_ephemeral_public_key,
        peer_ephemeral_public_key,
        initiator,
    )
    return ed25519_sign(identity_private_key, transcript)


def verify_exchange(
    public_key: bytes,
    signature: bytes,
    conversation_id: str,
    local_identity_id: str,
    peer_identity_id: str,
    local_identity_public_key: bytes,
    peer_identity_public_key: bytes,
    local_ephemeral_public_key: bytes,
    peer_ephemeral_public_key: bytes,
    peer_was_initiator: bool,
) -> bool:
    """Mirror KeyExchange.verifyExchange: params describe OUR view, the
    transcript is rebuilt from the peer's perspective."""
    transcript = build_transcript(
        conversation_id,
        peer_identity_id,
        local_identity_id,
        peer_identity_public_key,
        local_identity_public_key,
        peer_ephemeral_public_key,
        local_ephemeral_public_key,
        peer_was_initiator,
    )
    return ed25519_verify(public_key, signature, transcript)


# --------------------------------------------------------------------------
# AES-256-GCM (mirrors AesGcm.with256bits usage in handshake confirmations)
# --------------------------------------------------------------------------

def gcm_encrypt(key32: bytes, plaintext: bytes, aad: bytes = b"") -> dict:
    """Returns {'nonce': bytes, 'ciphertext': bytes, 'mac': bytes}."""
    nonce = os.urandom(12)
    ct = AESGCM(key32).encrypt(nonce, plaintext, aad)
    return {"nonce": nonce, "ciphertext": ct[:-16], "mac": ct[-16:]}


def gcm_decrypt(key32: bytes, nonce: bytes, ciphertext: bytes, mac: bytes, aad: bytes = b"") -> bytes:
    return AESGCM(key32).decrypt(nonce, ciphertext + mac, aad)


# --------------------------------------------------------------------------
# Sealed-box vcard encryption (mirrors asymetric_encryption.dart)
# --------------------------------------------------------------------------

def sealed_box_encrypt(public_key_b64: str, plaintext: str) -> str:
    """X25519 sealed box: ephemeral pub || 12-byte nonce || ct || mac,
    base64 (standard, padded) encoded as a single string."""
    recipient_pub = b64_decode_tolerant(public_key_b64)
    if len(recipient_pub) != 32:
        raise ValueError("Recipient public key must be 32 bytes.")
    ephemeral = x25519.X25519PrivateKey.generate()
    shared_secret = ephemeral.exchange(
        x25519.X25519PublicKey.from_public_bytes(recipient_pub)
    )
    box = gcm_encrypt(shared_secret, plaintext.encode("utf-8"))
    packed = (
        ephemeral.public_key().public_bytes_raw()
        + box["nonce"]
        + box["ciphertext"]
        + box["mac"]
    )
    return base64.b64encode(packed).decode("ascii")


def sealed_box_decrypt(private_key_b64: str, packed_message_b64: str) -> str:
    """Inverse of sealed_box_encrypt using OUR X25519 private key."""
    private_key, packed = _unpack_sealed_box(private_key_b64, packed_message_b64)
    ephemeral_pub, nonce, ciphertext, mac = packed
    shared_secret = derive_shared_secret(private_key, ephemeral_pub)
    plaintext = gcm_decrypt(shared_secret, nonce, ciphertext, mac)
    return plaintext.decode("utf-8")


def _unpack_sealed_box(private_key_b64: str, packed_message_b64: str):
    """Shared guts of sealed_box_decrypt / open_sealed_box.

    Returns (x25519_private_key_bytes, (ephemeral_pub, nonce, ct, mac)).
    """
    packed = b64_decode_tolerant(packed_message_b64)
    if len(packed) < 32 + 12 + 16:
        raise ValueError("Encrypted message is malformed or truncated.")
    raw_private = (
        b64_decode_tolerant(private_key_b64)
        if _is_b64_key(private_key_b64)
        else private_key_b64
    )
    return (
        raw_private,
        (packed[:32], packed[32:44], packed[44:-16], packed[-16:]),
    )


def seal_for_peer(peer_x25519_public_key: str, plaintext: bytes) -> tuple[str, str]:
    """Seal [plaintext] to an X25519 public key for the /dh-drop route.

    Returns (dh_enc_key, dh_enc_nonce) as urlsafe base64. dh_enc_key is the
    full packed box (ephemeral pub || nonce || ciphertext || mac) and
    dh_enc_nonce is the AEAD nonce, carried separately so the recipient can
    confirm it is decrypting the drop it was handed.

    Mirrors the recipient side of the app's asymetric_encryption.dart.
    """
    recipient_pub = b64_decode_tolerant(peer_x25519_public_key)
    if len(recipient_pub) != 32:
        raise ValueError("Peer DH public key must be 32 bytes.")

    ephemeral = generate_ephemeral_key_pair()
    shared_secret = derive_shared_secret(ephemeral["private_key"], recipient_pub)
    box = gcm_encrypt(shared_secret, plaintext)
    packed = (
        ephemeral["public_key"]
        + box["nonce"]
        + box["ciphertext"]
        + box["mac"]
    )
    return b64url_encode(packed), b64url_encode(box["nonce"])


def open_dh_drop(private_key_b64: str, dh_enc_key: str,
                 expected_nonce: str | None = None) -> bytes:
    """Decrypt a /dh-drop box with our own X25519 private key.

    The recipient's static X25519 key is the one that was published on their
    contact card, so the sender's ECDH here lands on the same secret their
    chat session will use.
    """
    private_key, (ephemeral_pub, nonce, ciphertext, mac) = _unpack_sealed_box(
        private_key_b64, dh_enc_key
    )
    if expected_nonce and b64_decode_tolerant(expected_nonce) != nonce:
        raise ValueError("dh drop nonce does not match the one it was sent with")
    shared_secret = derive_shared_secret(private_key, ephemeral_pub)
    return gcm_decrypt(shared_secret, nonce, ciphertext, mac)


_B64_KEY_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_="
)


def _is_b64_key(value: str) -> bool:
    """Is this a base64 (or base64url) 32 byte key rather than raw key bytes?

    32 bytes is 44 chars with padding or 43 without, and Dart's
    base64UrlEncode never pads, so both lengths have to be accepted. Callers
    hand us whichever of the two the contact card happened to carry.
    """
    if not isinstance(value, str) or len(value) not in (43, 44):
        return False
    return not (set(value) - _B64_KEY_CHARS)


# --------------------------------------------------------------------------
# JSON file stores (explicit stand-in for the app's secure storage)
# --------------------------------------------------------------------------

class JsonStore:
    """Trivial JSON persistence. One file per collection."""

    def __init__(self, directory):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)

    def _path(self, name: str) -> Path:
        return self.dir / f"{name}.json"

    def load(self, name: str, default=None):
        path = self._path(name)
        if not path.exists():
            return default if default is not None else {}
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return default if default is not None else {}

    def save(self, name: str, data) -> None:
        tmp = self._path(name).with_suffix(".json.tmp")
        tmp.write_text(
            json.dumps(data, indent=2, sort_keys=True), encoding="utf-8"
        )
        tmp.replace(self._path(name))


def _ser_bytes(value: bytes) -> str:
    return b64url_encode(value)


def _deser_bytes(value: str) -> bytes:
    return b64url_decode(value)


class CryptoState:
    """Owns identity, contacts, sessions, ratchets and skipped keys for one bot.

    Everything lives in {directory}/ files (identity.json, contacts.json,
    sessions.json, ratchets.json, skipped.json). Keys/chain secrets are
    stored url-safe base64, exactly like the app's ratchet_store JSON fields.
    """

    def __init__(self, directory):
        self.store = JsonStore(directory)
        self.identity = self.store.load("identity") or None
        self.dh_key = self.store.load("dh_key") or None
        self.contacts = self.store.load("contacts")
        self.sessions = self.store.load("sessions")
        self.ratchets = self.store.load("ratchets")
        self.skipped = self.store.load("skipped")

    # ---- identity ----
    def ensure_identity(self, identity_id: str) -> None:
        loaded = self.store.load("identity")
        if loaded and loaded.get("identity_id"):
            self.identity = loaded
            if loaded.get("identity_id") != identity_id:
                print(f"[crypto] note: identity id changed {loaded['identity_id']} -> {identity_id}")
            return
        keypair = generate_identity_key()
        self.identity = {
            "identity_id": identity_id,
            "private_key": _ser_bytes(keypair["private_key"]),
            "public_key": _ser_bytes(keypair["public_key"]),
        }
        self.save()

    @property
    def public_key_b64(self) -> str:
        return self.identity["public_key"]

    @property
    def public_key_bytes(self) -> bytes:
        return _deser_bytes(self.identity["public_key"])

    @property
    def private_key_bytes(self) -> bytes:
        return _deser_bytes(self.identity["private_key"])

    # ---- long lived X25519 DH key (published on our contact card) ----
    def ensure_dh_key(self) -> dict:
        """Static X25519 pair used for /dh-drop, distinct from the Ed25519
        identity above and from the per-handshake ephemerals."""
        if self.dh_key and self.dh_key.get("private_key"):
            return self.dh_key
        keypair = generate_ephemeral_key_pair()
        self.dh_key = {
            "private_key": _ser_bytes(keypair["private_key"]),
            "public_key": _ser_bytes(keypair["public_key"]),
        }
        self.save()
        return self.dh_key

    @property
    def dh_public_key_b64(self) -> str:
        return self.ensure_dh_key()["public_key"]

    @property
    def dh_private_key_bytes(self) -> bytes:
        return _deser_bytes(self.ensure_dh_key()["private_key"])

    @property
    def dh_public_key_bytes(self) -> bytes:
        """Raw 32 byte X25519 public key, which is what a dh drop seals."""
        return _deser_bytes(self.ensure_dh_key()["public_key"])

    # ---- ratchets ----
    def get_ratchet(self, conversation_id: str):
        raw = self.ratchets.get(conversation_id)
        if raw is None:
            return None
        return {
            "root": _deser_bytes(raw["root"]),
            "send": _deser_bytes(raw["send"]),
            "receive": _deser_bytes(raw["receive"]),
            "sendIndex": int(raw.get("sendIndex", 0)),
            "receiveIndex": int(raw.get("receiveIndex", 0)),
        }

    def set_ratchet(self, conversation_id: str, state: dict) -> None:
        self.ratchets[conversation_id] = {
            "root": _ser_bytes(state["root"]),
            "send": _ser_bytes(state["send"]),
            "receive": _ser_bytes(state["receive"]),
            "sendIndex": int(state.get("sendIndex", 0)),
            "receiveIndex": int(state.get("receiveIndex", 0)),
        }
        self.save()

    def get_skipped(self, conversation_id: str) -> dict:
        raw = self.skipped.get(conversation_id)
        if not raw:
            return {}
        return {int(k): _deser_bytes(v) for k, v in raw.items()}

    def set_skipped(self, conversation_id: str, skipped: dict) -> None:
        self.skipped[conversation_id] = {
            str(k): _ser_bytes(v) for k, v in skipped.items()
        }
        self.save()

    def establish_ratchet(
        self, conversation_id: str, shared_secret: bytes, initiator: bool
    ) -> dict:
        state = ratchet_initialize(shared_secret, initiator)
        self.set_ratchet(conversation_id, state)
        self.set_skipped(conversation_id, {})
        return state

    # ---- sessions ----
    def get_session(self, conversation_id: str) -> dict | None:
        raw = self.sessions.get(conversation_id)
        if raw is None:
            return None
        session = {k: v for k, v in raw.items() if k != "symmetric_key"}
        if raw.get("symmetric_key"):
            session["symmetric_key"] = _deser_bytes(raw["symmetric_key"])
        return session

    def set_session(self, conversation_id: str, session: dict) -> None:
        data = {k: v for k, v in session.items() if k != "symmetric_key"}
        if session.get("symmetric_key") is not None:
            data["symmetric_key"] = _ser_bytes(session["symmetric_key"])
        self.sessions[conversation_id] = data
        self.save()

    def mark_session_established(self, conversation_id: str, symmetric_key: bytes,
                                 initiator: bool = True) -> None:
        self.set_session(
            conversation_id,
            {"symmetric_key": symmetric_key, "status": 2, "initiator": initiator},
        )

    # ---- contacts ----
    def save_contact(self, user_id: str, contact: dict) -> None:
        self.contacts[user_id] = contact
        self.save()

    def save(self) -> None:
        self.store.save("identity", self.identity)
        self.store.save("dh_key", self.dh_key)
        self.store.save("contacts", self.contacts)
        self.store.save("sessions", self.sessions)
        self.store.save("ratchets", self.ratchets)
        self.store.save("skipped", self.skipped)


def ratchet_state_to_b64(state: dict) -> dict:
    """Serialize a ratchet state to the app's stored JSON shape."""
    return {
        "root": _ser_bytes(state["root"]),
        "send": _ser_bytes(state["send"]),
        "receive": _ser_bytes(state["receive"]),
        "sendIndex": int(state["sendIndex"]),
        "receiveIndex": int(state["receiveIndex"]),
    }


def ratchet_state_from_b64(raw: dict) -> dict:
    return {
        "root": _deser_bytes(raw["root"]),
        "send": _deser_bytes(raw["send"]),
        "receive": _deser_bytes(raw["receive"]),
        "sendIndex": int(raw.get("sendIndex", 0)),
        "receiveIndex": int(raw.get("receiveIndex", 0)),
    }


def parse_bypass_secret(secret: dict) -> dict:
    """Expand a pasted secret into concrete crypto material.

    Expected input shape (app's temporaryContact / scanned payload):
      {
        'contact_key': 'ABCD-EFGHJ',
        'symmetric_key': '<b64url 32 bytes>',
        'ratchet_state': {root, send, receive, sendIndex, receiveIndex}
      }
    """
    contact_key = str(secret.get("contact_key")).strip()
    symmetric_key = b64url_decode(str(secret.get("symmetric_key")))
    if len(symmetric_key) != 32:
        raise ValueError("symmetric_key must decode to 32 bytes")
    ratchet_state = secret.get("ratchet_state")
    if isinstance(ratchet_state, dict):
        ratchet_state = ratchet_state_from_b64(ratchet_state)
    return {
        "contact_key": contact_key,
        "symmetric_key": symmetric_key,
        "ratchet_state": ratchet_state,
    }