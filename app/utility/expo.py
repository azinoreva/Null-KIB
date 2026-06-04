from app.log import logger
import requests
from exponent_server_sdk import (
    DeviceNotRegisteredError,
    PushClient,
    PushMessage,
    PushServerError,
    PushTicketError,
)
from requests.exceptions import ConnectionError, HTTPError

# Reuse one session
session = requests.Session()
session.headers.update({
    "accept": "application/json",
    "accept-encoding": "gzip, deflate",
    "content-type": "application/json",
})

# Reuse one client
push_client = PushClient(session=session)


def send_push_message(token: str, message: str, extra: dict | None = None):
    # Hard guard — never send garbage to Expo
    if not PushClient.is_exponent_push_token(token):
        logger.warning("Invalid Expo push token: %s", token)
        return {"status": "invalid_token"}

    try:
        ticket = push_client.publish(
            PushMessage(
                to=token,
                title="Notification",
                body=message,
                sound="default",
                data=extra or {},
            )
        )

        # Validates enqueueing, not delivery
        ticket.validate_response()

        return {
            "status": "queued",
            "ticket_id": ticket.id,
        }

    except DeviceNotRegisteredError:
        logger.info("Expo push token unregistered: %s", token)
        return {"status": "unregistered"}

    except (PushServerError, PushTicketError, ConnectionError, HTTPError) as exc:
        logger.exception(
            "Expo push failed",
            extra={
                "token": token,
                "message": message,
                "extra": extra,
            },
        )
        return {"status": "error", "error": str(exc)}