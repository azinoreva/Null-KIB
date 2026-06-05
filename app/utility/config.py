from dataclasses import dataclass
import os
from dotenv import load_dotenv

load_dotenv()

@dataclass(frozen=True)
class Settings:
	jwe_secret: str = os.getenv("JWE_SECRET", "")
	jwe_issuer: str = os.getenv("JWE_ISSUER", "Null-Backend")
	jwe_exp_minutes: int = int(os.getenv("JWE_EXP_MINUTES", "60"))
	password_salt: str = os.getenv("PASSWORD_SALT", "")
	paystack_secret_key: str = os.getenv("PAYSTACK_SECRET_KEY", "")
	redis_url: str = os.getenv("REDIS_URL")
	invitation_jws_key: str = os.getenv("INVITATION_JWS_KEY", "")
	root_user_id: str = os.getenv("ROOT_USER_ID", "root")
	root_password: str = os.getenv("ROOT_PASSWORD", "")
	

settings = Settings()