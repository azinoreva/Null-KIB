from dataclasses import dataclass, field
import os
from dotenv import load_dotenv

load_dotenv()

def get_hours_media_types() -> list[str]:
    raw = os.getenv("HOURS_MEDIA_TYPES", "")
    return [item.strip() for item in raw.split(",") if item.strip()]


@dataclass(frozen=True)
class Settings:
    jwe_secret: str = os.getenv("JWE_SECRET", "")
    jwe_issuer: str = os.getenv("JWE_ISSUER", "Null-Backend")
    jwe_exp_minutes: int = int(os.getenv("JWE_EXP_MINUTES", "60"))
    salt: str = os.getenv("PASSWORD_SALT", "")
    redis_url: str = os.getenv("REDIS_URL")
    invitation_jws_key: str = os.getenv("INVITATION_JWS_KEY", "")
    root_password: str = os.getenv("ROOT_PASSWORD", "")
    max_media_size: int = int(os.getenv("MAX_MEDIA_SIZE", str(1 * 1024 * 1024 * 1024)))
    media_url: str = os.getenv("MEDIA_URL", "http://127.0.0.1:9000")
    server_name: str = os.getenv("SERVER_NAME", "Null-Official")
    server_id: str = os.getenv("SERVER_ID", "server_2")
    upload_private_key: str = os.getenv("UPLOAD_PRIVATE_KEY", "")

    signing_key: str = os.getenv("AUTHORITY_PRIVATE_KEY", "")
    annotator_id: str = os.getenv("ANOTATOR_ID")
    annotator_password: str = os.getenv("ANOTATOR_PASSWORD")

    hours_media_types: list[str] = field(default_factory=get_hours_media_types)

    server_private_key: str = os.getenv("SERVER_PRIVATE_KEY", "")
    server_public_key: str = os.getenv("SERVER_PUBLIC_KEY", "")
    null_service_public_key: str = os.getenv("NULL_SERVICE_PUBLIC_KEY", "")

    server_type: str = os.getenv("SERVER_TYPE", "public")

    def __post_init__(self) -> None:
        database_url = (self.database_url or "").strip()
        if not database_url:
            raise ValueError("DATABASE_URL must be set and must use PostgreSQL.")
        if database_url.startswith(("postgres://", "postgresql://")):
            database_url = "postgresql+asyncpg://" + database_url.split("://", 1)[1]
        elif not database_url.startswith("postgresql+asyncpg://"):
            raise ValueError("DATABASE_URL must use the postgresql+asyncpg:// URL scheme.")
        object.__setattr__(self, "database_url", database_url)

    federation_private_key: str = os.getenv("FEDERATION_PRIVATE_KEY", "")
    federation_public_key: str = os.getenv("FEDERATION_PUBLIC_KEY", "")
    directory_url: str = os.getenv("DIRECTORY_URL", "")
    server_public_url: str = os.getenv("SERVER_PUBLIC_URL", "")
    directory_refresh_seconds: int = int(os.getenv("DIRECTORY_REFRESH_SECONDS", str(24 * 60 * 60)))
    directory_timeout_seconds: float = float(os.getenv("DIRECTORY_TIMEOUT_SECONDS", "10"))

    s2s_rest_threshold: int = int(os.getenv("S2S_REST_THRESHOLD", "5"))
    s2s_rest_window_seconds: int = int(os.getenv("S2S_REST_WINDOW_SECONDS", "60"))
    s2s_ws_idle_seconds: int = int(os.getenv("S2S_WS_IDLE_SECONDS", "300"))
    s2s_ws_idle_sweep_seconds: int = int(os.getenv("S2S_WS_IDLE_SWEEP_SECONDS", "15"))
    s2s_ws_enabled: bool = os.getenv("S2S_WS_ENABLED", "1") not in ("0", "false", "False")
    s2s_ws_connect_timeout: float = float(os.getenv("S2S_WS_CONNECT_TIMEOUT", "5"))

    federation_clock_skew_seconds: int = int(os.getenv("FEDERATION_CLOCK_SKEW_SECONDS", "60"))
    federation_nonce_ttl_seconds: int = int(os.getenv("FEDERATION_NONCE_TTL_SECONDS", "300"))

    # Coordinator (Null-service) driven link handshake. Peers are no longer
    # discovered from a directory; every channel opens through a coordinator
    # minted single-use token.
    coordinator_url: str = os.getenv("NULL_COORDINATOR_URL", "")
    link_timeout_seconds: float = float(os.getenv("LINK_TIMEOUT_SECONDS", "10"))
    # How long the initiator waits for the peer's return dial after the link
    # call. The dial is outbound from the recipient, so this must cover the
    # coordinator lookup plus the peer's own connect to us.
    link_dial_deadline_seconds: float = float(os.getenv("LINK_DIAL_DEADLINE_SECONDS", "8"))

    # Outbox: messages are stored in the database before any connection is
    # prepared, and drain once the link is live. This bounds the retries.
    outbox_max_attempts: int = int(os.getenv("OUTBOX_MAX_ATTEMPTS", "50"))
    outbox_sweep_seconds: float = float(os.getenv("OUTBOX_SWEEP_SECONDS", "15"))

    database_url: str = os.getenv(
        "DATABASE_URL",
        "postgresql+asyncpg://postgres:postgres@localhost:5432/null",
    )


settings = Settings()
