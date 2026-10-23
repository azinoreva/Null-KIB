from enum import IntEnum
from pydantic import BaseModel, Field
from typing import Optional




class MessageType(IntEnum):
    # --- Existing Types ---
    exchange = 0
    message = 1
    media = 2
    ping = 3
    pong = 4
    join = 5
    leave = 6
    metadata = 7
    error = 8
    keys = 9
    read = 10
    received = 11
    polls = 12
    poll_vote = 13
    poll_close = 14
    pin = 15
    unpin = 16

    # --- New Text & Thread Modifiers ---
    edit = 17            # When a user updates a message's text content
    delete = 18          # Tells frontend to remove or display "Message deleted"
    thread_reply = 19    # Specifically for nested or side-channel replies

    # --- Rich Media & Context Extensions ---
    link_preview = 20    # Server-generated meta tags (title, image) for shared URLs
    location = 21        # Geolocation data (latitude/longitude)
    contact_card = 22    # VCard or user contact details share
    sticker = 23         # Dedicated sticker ID asset tracking

    # --- Real-Time User Interactions ---
    typing_start = 24    # "User is typing..." UI feedback trigger
    typing_stop = 25     # Clear the typing indicator instantly
    reaction_add = 26    # Emoji reactions (👍, ❤️) attached to a message ID
    reaction_remove = 27 # Removing an emoji reaction

    # --- Room & Moderation Controls ---
    room_rename = 28     # System notification: "User changed room name to X"
    room_avatar_update = 29
    user_mute = 30       # Admin muted a user in this channel
    user_kick = 31       # Admin kicked a user
    user_ban = 32        # Admin banned a user

    # --- Call & Signaling Orchestration ---
    call_start = 33      # Triggers the "Join VoIP Call" banner
    call_end = 34        # Summarizes call duration
    webrtc_signal = 35   # Relays WebRTC SDP/ICE candidates for peer-to-peer audio/video
    annotation = 36
    updates = 37        # "User status updates"
    
    voice_note = 38 


# Note that metadata can be used to expand this. But this is version 1
class Recipients(BaseModel):
    userId: str = Field(..., description="The ID of the user to send the message to", max_length=36)
    userName: Optional[str]  = Field(None, description="The name of the user to send the message to", max_length=50)


class MessageEmit(BaseModel):
    sender_id: str
    conversation_id: str
    messageId: str
    logicalId: str
    messageType: MessageType
    message: str
    messageOrder: Optional[int]
    nonce: str
    timestamp: int
    protocolVersion: int
    serverId: str
    senderSequence:int


# app/models/messages.py — only the two changed classes shown, rest unchanged

class Message(BaseModel):
    recipient_ids: list[Recipients]  = Field(..., description="The IDs of the users to send the message to", max_length=1000)
    serverId: str = Field(..., description="The server that should receive the message")
    messageId: str  = Field(..., description="The ID of the message", max_length=36)
    logicalId: str  = Field(..., description="The logical ID of the message", max_length=36)
    conversationId:str  = Field(..., description="The conversation id of the message usually the user_id", max_length=36)
    messageType: MessageType
    message: str  = Field(..., description="The message to send", max_length=1000000000)
    messageOrder: Optional[int] = Field(None, description="The order of the message in the conversation", le=10000000000)
    nonce: str  = Field(..., description="The nonce of the message", max_length=36)
    senderSequence: int = Field(..., description="The sequence of the message", le=10000000000)

