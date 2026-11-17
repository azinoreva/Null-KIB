from enum import IntEnum
from pydantic import BaseModel, Field
from typing import Optional




class MessageEmit(BaseModel):
    recipient_id: str
    username: str
    avatar: Optional[str] = None
    sender_id: str
    messageId: int
    message: str
    timestamp: int
    serverId: str


class Message(BaseModel):
    recipient_id: str = Field(..., description="The IDs of the users to send the message to", max_length=36)
    username: str = Field(..., max_length=20)
    messageId: int = Field(..., description="Client-side message id, unique per (recipient, sender) pair")
    message: str = Field(..., description="The message to send", max_length=300)
    avatar: str = Field(..., max_length=50)
    
