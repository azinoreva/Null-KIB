from pydantic import BaseModel, Field
from typing import List, Optional

class UserCreate(BaseModel):
    password: str = Field(min_length=8, max_length=15)

class UserSignUp(BaseModel):
    expired: bool = False
    password: Optional[str] = Field(default=None, min_length=8, max_length=15)



    