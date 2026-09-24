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
	password_salt: str = os.getenv("PASSWORD_SALT", "")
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

	server_type: str = os.getenv("SERVER_TYPE", "public")
      
settings = Settings()