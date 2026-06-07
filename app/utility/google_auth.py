
import os
import json
from google.oauth2 import service_account
from google.auth.transport.requests import Request

SCOPES = ["https://www.googleapis.com/auth/firebase.messaging"]

def get_access_token():
    credentials = service_account.Credentials.from_service_account_info(
        json.loads(os.getenv("FIREBASE_CONFIG")),
        scopes=SCOPES
    )
    credentials.refresh(Request())
    return credentials.token
