from pydantic import BaseModel, Field
from typing import List, Optional
from enum import Enum


class Server(BaseModel):
    serverId: str
    serverName: str
    mediaUrl: str
    mediaSizeLimit: int
    mediaTimer: int
    maxPayload: int
    capabilities: int
    colour: str

    class Config:
        orm_mode = True
        schema_extra = {
            "example": {
                "serverId": "server_1",
                "serverName": "Test Server",
                "mediaUrl": "http://localhost:8000/media",
                "mediaSizeLimit": 200000,
                "mediaTimer": 60,
                "maxPayload": 200000,
                "capabilities": 1,
                "colour": "#000000"
                
            }
        }
    
    