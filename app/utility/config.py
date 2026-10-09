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
	max_media_size: int = int(os.getenv("MAX_MEDIA_SIZE", str(1 * 1024 * 1024 * 1024)))  # Default to 1GB
	media_url: str = os.getenv("MEDIA_URL", "https://media.null.com")
	server_name: str = os.getenv("SERVER_NAME", "Null-Official")
	server_id: str = os.getenv("SERVER_ID", "server_2")
	upload_private_key: str = os.getenv("UPLOAD_PRIVATE_KEY", "")
    
	signing_key: str = os.getenv("AUTHORITY_PRIVATE_KEY", "")

	annotator_id: str=os.getenv("ANOTATOR_ID")

	annotator_password: str=os.getenv("ANOTATOR_PASSWORD")
      
	hours_media_types: list[str] = field(default_factory=get_hours_media_types)

	server_private_key: str = os.getenv("SERVER_PRIVATE_KEY", "")
	server_public_key: str = os.getenv("SERVER_PUBLIC_KEY", "")
	null_service_public_key: str = os.getenv("NULL_SERVICE_PUBLIC_KEY", "")

	server_type: str = os.getenv("SERVER_TYPE", "public")

	# ── Server-to-server federation ─────────────────────────────────────
	# Deliberately NOT the passport key above: this one only ever signs
	# inter-server envelopes, so leaking it cannot be used to mint users.
	federation_private_key: str = os.getenv("FEDERATION_PRIVATE_KEY", "")
	federation_public_key: str = os.getenv("FEDERATION_PUBLIC_KEY", "")

	# The separate application that owns the canonical server list.
	directory_url: str = os.getenv("DIRECTORY_URL", "")

	# How other servers reach this one. Needed to publish our own entry.
	server_public_url: str = os.getenv("SERVER_PUBLIC_URL", "")
	directory_refresh_seconds: int = int(os.getenv("DIRECTORY_REFRESH_SECONDS", str(24 * 60 * 60)))
	directory_timeout_seconds: float = float(os.getenv("DIRECTORY_TIMEOUT_SECONDS", "10"))

	# Escalate REST -> websocket once this many sends land in the window.
	s2s_rest_threshold: int = int(os.getenv("S2S_REST_THRESHOLD", "5"))
	s2s_rest_window_seconds: int = int(os.getenv("S2S_REST_WINDOW_SECONDS", "60"))

	# A socket with nothing flowing through it for this long is closed. There
	# is deliberately no keepalive, so this is the only thing that ends a link.
	s2s_ws_idle_seconds: int = int(os.getenv("S2S_WS_IDLE_SECONDS", "300"))
	s2s_ws_idle_sweep_seconds: int = int(os.getenv("S2S_WS_IDLE_SWEEP_SECONDS", "15"))
	s2s_ws_enabled: bool = os.getenv("S2S_WS_ENABLED", "1") not in ("0", "false", "False")
	s2s_ws_connect_timeout: float = float(os.getenv("S2S_WS_CONNECT_TIMEOUT", "5"))

	# Envelope freshness window and how long a spent nonce is remembered.
	federation_clock_skew_seconds: int = int(os.getenv("FEDERATION_CLOCK_SKEW_SECONDS", "60"))
	federation_nonce_ttl_seconds: int = int(os.getenv("FEDERATION_NONCE_TTL_SECONDS", "300"))

	database_url:str = os.getenv("DATABASE_URL", "postgresql://postgres:postgres@localhost:5432/null")
		
      
settings = Settings()