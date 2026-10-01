"""
Generates the keypair used only for server-to-server traffic.

Deliberately separate from server_private_key.pem: that one signs user
passports, and a leak of it should not also let an attacker forge inter-server
envelopes. The public half is what gets published in the server directory.

    python scripts/create_federation_keys.py

Refuses to overwrite an existing key unless --force is passed, because
replacing it invalidates every peer that has already cached the old public key.
"""

import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

KEY_DIR = Path(__file__).resolve().parent.parent
PRIVATE_KEY_FILE = KEY_DIR / "federation_private_key.pem"
PUBLIC_KEY_FILE = KEY_DIR / "federation_public_key.pem"


def create_federation_keys(force: bool = False) -> tuple[bytes, bytes]:
    if not force and (PRIVATE_KEY_FILE.exists() or PUBLIC_KEY_FILE.exists()):
        raise SystemExit(
            f"{PRIVATE_KEY_FILE.name} / {PUBLIC_KEY_FILE.name} already exist. "
            "Regenerating invalidates the public key every peer has cached. "
            "Pass --force if that is what you want."
        )

    private_key = ed25519.Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    PRIVATE_KEY_FILE.write_bytes(private_pem)
    # The directory carries the compact raw form, so print that too.
    PUBLIC_KEY_FILE.write_bytes(public_pem)

    import base64

    compact = base64.b64encode(
        public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    ).decode("ascii")

    return private_pem, public_pem, compact


if __name__ == "__main__":
    _private, _public, compact = create_federation_keys("--force" in sys.argv)
    print(f"Wrote {PRIVATE_KEY_FILE.name} and {PUBLIC_KEY_FILE.name}")
    print(f"Publish this as the peer publicKey: {compact}")
