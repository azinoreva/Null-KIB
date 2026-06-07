import json, os, firebase_admin
import requests
from firebase_admin import credentials
from firebase_admin import messaging

from app.log import logger
from app.models.enum_list import City
from app.utilities.google_auth import get_access_token

if not firebase_admin._apps:
    try:
        logger.info("Firebase admin app not initialized; loading credentials")
        firebase_config = json.loads(os.getenv("FIREBASE_CONFIG"))
        cred = credentials.Certificate(firebase_config)
        firebase_admin.initialize_app(cred)
        logger.info("Firebase admin app initialized successfully")
    except Exception as exc:  # pragma: no cover - relies on Firebase service
        logger.error("Failed to initialize Firebase admin app", exc_info=exc)
        raise
else:
    logger.info("Firebase admin app already initialized")

def send_to_city(city: str, title: str, body: str, data: dict = None):
    payload_data = data or {}
    logger.info("Preparing city notification for %s with data=%s", city, payload_data)
    message = messaging.Message(
        notification=messaging.Notification(
            title=title,
            body=body
        ),
        data=payload_data,
        topic=city
    )

    try:
        logger.info("Sending city notification %s/%s to topic %s", title, body, city)
        response = messaging.send(message)
        logger.info("City send response: %s", response)
    except Exception as exc:  # pragma: no cover - relies on Firebase service
        logger.exception("Failed to send Firebase notification to %s", city, exc_info=exc)
        return None
    return response


city_list = ["abuja", "lagos", "port-harcourt"]

def map_city_to_enums(enum_value: str):
    logger.info("Mapping enum %s to city topic", enum_value)
    if enum_value == City.port_harcourt:
        mapped = city_list[2]
    elif enum_value == City.lagos:
        mapped = city_list[1]
    else:
        mapped = city_list[0]
    logger.info("Enum %s resolved to %s", enum_value, mapped)
    return mapped
# add more as you go


def send_to_individual(token:str, title: str, body: str, data: dict = None):
    payload_data = data or {}
    logger.info("Preparing individual notification for token %s with data=%s", token, payload_data)
    message = messaging.Message(
        notification=messaging.Notification(
            title=title,
            body=body
        ),
        data=payload_data,
        token=token
    )

    try:
        logger.info("Sending individual notification %s/%s to token %s", title, body, token)
        response = messaging.send(message)
        logger.info("Individual send response: %s", response)
    except Exception as exc:  # pragma: no cover - relies on Firebase service
        logger.exception("Failed to send Firebase notification to %s", token, exc_info=exc)
        return None
    return response



PROJECT_ID = "chefyard-d29ca"

def send_push(token, title, body, data=None):
    url = f"https://fcm.googleapis.com/v1/projects/{PROJECT_ID}/messages:send"
    payload = {
        "message": {
            "token": token,
            "notification": {
                "title": title,
                "body": body
            },
            "data": data or {}
        }
    }
    logger.info("Preparing push request for token %s with payload %s", token, payload)

    headers = {
        "Authorization": f"Bearer {get_access_token()}",
        "Content-Type": "application/json"
    }

    try:
        res = requests.post(url, headers=headers, json=payload)
        logger.info("Push response status=%s body=%s", res.status_code, res.text)
        res.raise_for_status()
        the_json = res.json()
        logger.info("Push request succeeded with json %s", the_json)
        return the_json
    except requests.RequestException as exc:
        logger.error("Push request to token %s failed", token, exc_info=exc)
        return None


def send_push_topic(topic, title, body, data=None):
    url = f"https://fcm.googleapis.com/v1/projects/{PROJECT_ID}/messages:send"
    payload = {
        "message": {
            "topic": topic,
            "notification": {
                "title": title,
                "body": body
            },
            "data": data or {}
        }
    }
    logger.info("Preparing push request for topic %s with payload %s", topic, payload)

    headers = {
        "Authorization": f"Bearer {get_access_token()}",
        "Content-Type": "application/json"
    }

    try:
        res = requests.post(url, headers=headers, json=payload)
        logger.info("Push topic response status=%s body=%s", res.status_code, res.text)
        res.raise_for_status()
        the_json = res.json()
        logger.info("Push topic request succeeded with json %s", the_json)
        return the_json
    except requests.RequestException as exc:
        logger.error("Push request to topic %s failed", topic, exc_info=exc)
        return None
