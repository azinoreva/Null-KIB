import json
from pathlib import Path
from fastapi import APIRouter, HTTPException

router = APIRouter(prefix="", tags=["servers"])

SERVER_FILE = (
    Path(__file__).resolve().parent.parent / "utility" / "servers.json"
)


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


@router.get("/servers")
async def get_servers():
    return {"servers": load_servers()}