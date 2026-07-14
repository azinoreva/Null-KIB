# Note that this is not the main null server, this is a prototype of the null server.


import os
import json
import asyncio
import time
from fastapi import APIRouter
from pydantic import BaseModel, Field
from app.utility._redis import get_redis_client
from redis.asyncio import Redis



router = APIRouter(prefix="", tags=["servers"])

@router.get("/servers")
async def get_servers():
    """
    Returns a list of available servers.
    """
    # For demonstration purposes, we return a static list of servers.
    # In a real implementation, this could be dynamic based on server availability.
    # Capabilities is a bitmask representing the server's capabilities. For example, 0 is plain, 1 is feature-rich, etc.
    servers = [
        {"id": "server1", "name": "Server 1", "url": "wss://server1.example.com", "status": "online", "capabilities": 0, "server_code": "."},
        {"id": "server2", "name": "Server 2", "url": "wss://server2.example.com", "status": "online", "capabilities": 1, "server_code": "ns2"},
        {"id": "server3", "name": "Server 3", "url": "wss://server3.example.com", "status": "offline", "capabilities": 0, "server_code": "ns3"},
    ]
    return {"servers": servers}

