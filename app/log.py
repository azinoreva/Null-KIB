import logging
import re
from collections.abc import Mapping
from typing import Any


REDACTED = "[REDACTED]"
SENSITIVE_KEYS = {
    "access_token",
    "answer",
    "apikey",
    "authorization",
    "cookie",
    "credential",
    "credentials",
    "email",
    "invite_pin",
    "input",
    "jwe_secret",
    "otp",
    "passport",
    "password",
    "private_key",
    "privatekey",
    "refresh_token",
    "secret",
    "security_token",
    "token",
    "userid",
    "phone",
    "phonenumber",
    "value",
}
NORMALIZED_SENSITIVE_KEYS = {
    re.sub(r"[^a-z0-9]", "", sensitive_key)
    for sensitive_key in SENSITIVE_KEYS
}

_BEARER_RE = re.compile(r"(?i)(bearer\s+)[^\s,;]+")
_JWT_RE = re.compile(r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}(?![A-Za-z0-9_-])")
_URL_CREDENTIALS_RE = re.compile(r"(?i)(://[^/:\s]+:)[^@\s]+(@)")


def redact(value: Any, key: str | None = None) -> Any:
    """Return a log-safe representation without changing application data."""
    normalized_key = re.sub(r"[^a-z0-9]", "", key.lower()) if key else ""
    if normalized_key in NORMALIZED_SENSITIVE_KEYS or normalized_key.endswith("token"):
        return REDACTED
    if isinstance(value, Mapping):
        return {str(item_key): redact(item_value, str(item_key)) for item_key, item_value in value.items()}
    if isinstance(value, (list, tuple, set)):
        return type(value)(redact(item) for item in value)
    if isinstance(value, bytes):
        return REDACTED
    if isinstance(value, str):
        return redact_text(value)
    return value


def redact_text(value: str) -> str:
    value = _BEARER_RE.sub(r"\1" + REDACTED, value)
    value = _JWT_RE.sub(REDACTED, value)
    return _URL_CREDENTIALS_RE.sub(r"\1" + REDACTED + r"\2", value)


class RedactingFormatter(logging.Formatter):
    """Redact both log arguments and exception tracebacks at the output edge."""

    def format(self, record: logging.LogRecord) -> str:
        message = super().format(record)
        return redact_text(message)


logger = logging.getLogger("worker_logger")
logger.setLevel(logging.INFO)
logger.propagate = False

console_handler = logging.StreamHandler()
console_handler.setFormatter(
    RedactingFormatter(
        "[%(asctime)s] [%(levelname)s] [%(name)s]: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
)
if not logger.handlers:
    logger.addHandler(console_handler)

# Example usage
if __name__ == "__main__":
    logger.info("Logger initialized successfully.")
    logger.warning("This is a warning example.")
    logger.error("This is an error example.")

