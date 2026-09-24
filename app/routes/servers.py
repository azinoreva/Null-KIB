from __future__ import annotations

import base64
import json
import time
from pathlib import Path
from typing import Annotated

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field

from app.utility.auth import require_jwe_auth
from app.utility.config import settings

router = APIRouter(prefix="", tags=["servers"])

SERVER_FILE = (
    Path(__file__).resolve().parent.parent / "utility" / "servers.json"
)
# Use a DB to populate this later on.


def load_servers():
    try:
        with SERVER_FILE.open("r", encoding="utf-8") as f:
            servers = json.load(f)

        if not isinstance(servers, list):
            raise ValueError("Server file must contain a list.")

        return servers

    except FileNotFoundError:
        raise HTTPException(
            status_code=500,
            detail="Server configuration file not found."
        )

    except (json.JSONDecodeError, ValueError):
        raise HTTPException(
            status_code=500,
            detail="Invalid server configuration."
        )


# ============================================================
# List servers
# ============================================================

@router.get("/servers")
async def get_servers(user: dict = Depends(require_jwe_auth)):
    return {"servers": load_servers()}