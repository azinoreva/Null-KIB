from pydantic import BaseModel, Field
from typing import List, Optional

class UserCreate(BaseModel):
    password: str = Field(min_length=8, max_length=15)

class UserSignUp(BaseModel):
    expired: bool = False
    password: Optional[str] = Field(default=None, min_length=8, max_length=15)



class UserAccountCreate:  
    phone_number: str = Field(..., min_length=10, max_length=15)
    password: str = Field(min_length=8, max_length=20)


# This information must sit in database.
class UserAccount:
    _id: str
    phone_number: Optional[str]
    password: Optional[str] # Hashed password
    salt_version: int
    invitation_count: int
    last_invitation_reset: Optional[int]  # Timestamp of the last invitation count reset
    push_notification_token: Optional[str]
    date_created: int
    encrypted_blob: Optional[str]  # Encrypted blob of password so that the user can sign in when they forget their password. This is a one-time encrypted blob that is created when the user signs up. It is used to create a new password for the user when they forget their password. The encrypted blob is created using the user's password and a salt. The salt version is stored in the database so that we can use the correct salt version when decrypting the blob. The encrypted blob is deleted after it is used to create a new password for the user. This is to ensure that the user cannot use the same encrypted blob to create multiple passwords. The encrypted blob is also deleted after 24 hours to ensure that it cannot be used after that time period.
    class Config:
        schema_extra = {
            "example": {
                "_id": "user_1234567890abcdef",
                "phone_number": "+1234567890",
                "password": "hashed_password_here",
                "salt_version": 1,
                "invitation_count": 0,
                "last_invitation_reset": 1620000000,
                "push_notification_token": None,
                "date_created": 1620000000,
                "encrypted_blob": None
            }
        }
# What this does is make it optional to have a password, but if it is provided, it must be between 8 and 20 characters long. This allows for the creation of user accounts that may not require a password (for example, if they are authenticated through another method), while still enforcing password length requirements when a password is provided. 
# A user must be more than 30 days before they can invite another user. This is to prevent abuse of the invitation system. The invitation count resets every 24 hours, allowing users to invite a limited number of new users each day.