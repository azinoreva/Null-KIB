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

    database_url: str = os.getenv(
        "DATABASE_URL",
        "postgresql+asyncpg://postgres:postgres@localhost:5432/null",
    )


settings = Settings()
