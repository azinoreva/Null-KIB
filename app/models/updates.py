from pydantic import BaseModel, Field
from typing import Optional, List
from enum import Enum

class Categories(str, Enum):
    # News & Current Affairs
    politics = "politics"
    government = "government"
    law = "law"
    news = "news"
    world = "world"
    local = "local"
    crime = "crime"
    weather = "weather"
    
    # Business & Economy
    business = "business"
    finance = "finance"
    investing = "investing"
    crypto = "crypto"
    markets = "markets"
    startups = "startups"
    economy = "economy"
    real_estate = "real_estate"
    jobs = "jobs"
    career = "career"
    
    # Tech & Science
    technology = "technology"
    gadgets = "gadgets"
    ai = "ai"
    software = "software"
    cybersecurity = "cybersecurity"
    science = "science"
    space = "space"
    environment = "environment"
    climate = "climate"
    
    # Health & Lifestyle  
    health = "health"
    medicine = "medicine"
    nutrition = "nutrition"
    fitness = "fitness"
    wellness = "wellness"
    mental_health = "mental_health"
    parenting = "parenting"
    relationships = "relationships"
    lifestyle = "lifestyle"
    
    # Education & Learning
    education = "education"
    academic = "academic"
    learning = "learning"
    books = "books"
    languages = "languages"
    
    # Entertainment & Culture
    entertainment = "entertainment"
    movies = "movies"
    tv = "tv"
    music = "music"
    art = "art"
    theater = "theater"
    celebrity = "celebrity"
    pop_culture = "pop_culture"
    
    # Sports
    sports = "sports"
    football = "football"
    basketball = "basketball"
    soccer = "soccer"
    tennis = "tennis"
    motorsports = "motorsports"
    esports = "esports"
    gaming = "gaming"
    
    # Other Interests
    travel = "travel"
    food = "food"
    cooking = "cooking"
    drinks = "drinks"
    fashion = "fashion"
    beauty = "beauty"
    home_garden = "home_garden"
    diy = "diy"
    automotive = "automotive"
    pets = "pets"
    animals = "animals"
    hobbies = "hobbies"
    photography = "photography"
    
    # Society
    religion = "religion"
    spirituality = "spirituality"
    social = "social"
    community = "community"
    activism = "activism"
    history = "history"

# So updates are public, private updates are simply messages sent to everyone on updates list while global updates are not encrypted
class Media(BaseModel):
    media_url: str
    media_type: str
    media_description:str

class updatesModel(BaseModel):
    nickname: str = Field(..., max_length=15, description="The name of the poster")
    media: Optional[Media] = Field(None, description="The media of the update")
    text: str = Field(..., max_length=10000, description="Not encrypted")
    category: Categories 
    hashtag: str = Field(..., max_length=10000, description="This is a tag that is used to deeply root the categories")




class RequestUpdates(BaseModel):
    user_ids: Optional[List[str]] = Field(None,"The user IDs to retrieve updates for, this is for people who want to see updates from specific people only and not everyone")
    category: Optional[Categories] = Field(None)
    hashtags: Optional[List[str]] = Field(None)
    before: Optional[int] = None
    limit: int = Field(default=20, le=100)

# Return a list of hashtags that are available or trending.
class ReturnListAvailable(BaseModel):
    hashtags: List[str] = Field(..., max_length=10000, description="The list of hashtags")

class MarkUpdateRead(BaseModel):
    update_id: str
    like: bool = Field(False, description="If the update has been liked")
    follow: bool = Field(False, description="If the updater has been followed")
    dislike: bool = Field(False, description="If the update has been disliked")

class UpdatesResponse(BaseModel):
    update_id: str
    user_id: str
    nickname: Optional[str] = Field(None, description="The name of the poster")
    text: str = Field(..., description="Could be encrypted or not payload to be saved for the user")
    expires: int
    media: Optional[Media] = Field(None, description="If the update is media, it is in here")


class UpdateProgress(BaseModel):
    update_id: str
    views: int
    likes: int
    follows: int
    dislikes: int