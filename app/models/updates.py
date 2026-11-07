from pydantic import BaseModel, Field
from typing import Optional, List, Annotated, Literal
from enum import Enum

"""
Important info here: The annotation engine is simply categorising videos and images. 
The text NLP checker simply checks for posts that have been reported. The server does not delete unless it has been reported and the annotator agrees.
"""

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
    disaster = "disaster"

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
    study = "study"
    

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



class FlagsEnum(str, Enum):
    # Sexual content
    SEXUAL_ABUSE = 'sexual abuse or exploitation'
    RAPE = 'non-consensual sexual content'
    SEXUAL_HARASSMENT = 'sexual harassment'
    PORNOGRAPHY = 'explicit pornography'
    SEXTORTION = 'sextortion / intimate image abuse'

    # Hate
    HATE_RACISM = 'racism and racial slurs'
    HATE_MISOGYNY = 'misogyny and sexism'
    HATE_HOMOPHOBIA_TRANSPHOBIA = 'homophobia and transphobia'
    HATE_ANTISEMITISM_ISLAMOPHOBIA = 'antisemitism and Islamophobia'
    HATE_XENOPHOBIA = 'xenophobia and anti-immigrant hate'
    HATE_ABLEISM = 'ableism'
    HATE_SPEECH = 'hate speech and dehumanizing rhetoric'
    HATE_SUPREMACIST = 'white supremacist / supremacist ideology'
    HATE_CASTE = 'caste-based discrimination'

    # Violence
    VIOLENCE_GORE = 'graphic violence and gore'
    VIOLENCE_THREATS = 'threats of violence'
    VIOLENCE_INCITEMENT = 'incitement to violence'
    VIOLENCE_TERRORISM = 'terrorism and extremist propaganda'
    VIOLENCE_MASS_GLORIFICATION = 'glorification of mass violence'
    VIOLENCE_ANIMAL_CRUELTY = 'animal cruelty'
    VIOLENCE_TARGETED_THREATS = 'violent threats against individuals or groups'
    VIOLENCE_EXECUTION_FOOTAGE = 'footage of executions or beheadings'

    # Harassment
    HARASSMENT_BULLYING = 'bullying and cyberbullying'
    HARASSMENT_DOXXING = 'doxxing (publishing private information)'
    HARASSMENT_STALKING = 'stalking and unwanted contact'
    HARASSMENT_COORDINATED = 'coordinated harassment campaigns'
    HARASSMENT_PILE_ON = 'targeted abuse and pile-ons'
    HARASSMENT_REVENGE_PORN = 'revenge porn / non-consensual sharing'
    HARASSMENT_INTIMIDATION = 'threats and intimidation'
    HARASSMENT_IMPERSONATION = 'impersonation used to harass'

    # Self-harm
    SELF_HARM_SUICIDE = 'suicide content and methods'
    SELF_HARM_INJURY = 'self-injury imagery and instructions'
    SELF_HARM_EATING_DISORDER = 'eating disorder promotion (pro-ana/pro-mia)'
    SELF_HARM_DANGEROUS_CHALLENGES = 'dangerous challenges and risky acts'
    SELF_HARM_GLORIFICATION = 'glorification of self-harm'
    SELF_HARM_INSTRUCTIONS = 'instructions for self-harm'

    # Misinformation
    MISINFO_DISINFORMATION = 'disinformation and fake news'
    MISINFO_HEALTH = 'health misinformation (e.g., anti-vaccine falsehoods)'
    MISINFO_ELECTION = 'election misinformation'
    MISINFO_FRAUD_SCAMS = 'fraud and scams (phishing, financial scams)'
    MISINFO_IMPERSONATION = 'impersonation and fake accounts'
    MISINFO_CONSPIRACY = 'conspiracy theories causing harm'
    MISINFO_DEEPFAKES = 'manipulated media / deepfakes'
    MISINFO_FALSE_CRISIS = 'false crisis information'

    # Illegal
    ILLEGAL_DRUGS = 'drug sales and drug manufacturing instructions'
    ILLEGAL_WEAPONS = 'illegal weapons sales and trafficking'
    ILLEGAL_HUMAN_TRAFFICKING = 'human trafficking'
    ILLEGAL_EXTREMIST_RECRUITMENT = 'extremist recruitment'
    ILLEGAL_STOLEN_GOODS = 'stolen goods and fraud'
    ILLEGAL_WILDLIFE = 'wildlife trafficking'
    ILLEGAL_COUNTERFEIT = 'counterfeit goods'
    ILLEGAL_GAMBLING = 'illegal gambling operations'
    ILLEGAL_HACKING = 'hacking/cracking instructions for wrongdoing'


class Annotations(BaseModel):
    category: Categories
    score: float
    
class ContentContext(str, Enum):
    ENDORSED = "endorsed"
    QUOTED = "quoted"
    CONDEMNED = "condemned"
    EDUCATIONAL = "educational"
    FICTIONAL = "fictional"
    DESCRIPTIVE = "descriptive",
    UNCLEAR= "unclear"
    
class Flag(BaseModel):
    name: FlagsEnum
    intensity_percent: int = Field(ge=0, le=100)
    context: ContentContext

class RequestUpdate(BaseModel):
    update_id: str = Field(..., max_length=40, description="The id of the update to fetch")


class SentAnnotations(BaseModel):
    update_id: str
    user_id:str
    annotations: List[Annotations] 
    safety: List[Flag]


class AcknowledgeUpdate(BaseModel):
    update_id: str = Field(..., max_length=40)


class DeleteUpdate(BaseModel):
    update_id: str = Field(..., max_length=40, description="The id of the update to delete")


# So updates are public, private updates are simply messages sent to everyone on
# updates list while global updates are not encrypted


class updatesModel(BaseModel):
    nickname: str = Field(..., max_length=15, description="The name of the poster")
    avatar: Optional[str] = Field(None, max_length=5000, description="Avatar spec or URL for the poster")
    media: bool = Field(..., description="Whether the update contains media")
    text: str = Field(..., max_length=10000, description="Not encrypted")
    categories: List[Categories] = Field(..., description="The categories of the update")
    hashtag: Optional[str] = Field(None, max_length=300, description="This is a tag that is used to deeply root the categories, seperated by commas")


class RequestUpdates(BaseModel):
    user_ids: Optional[List[str]] = Field(None, description="The user IDs to retrieve updates for, this is for people who want to see updates from specific people only and not everyone", max_length=100)
    category: Optional[Categories] = Field(None, description="A single category to filter by")
    categories: Optional[List[Categories]] = Field(None, max_length=50, description="Multiple categories to filter by (used by the feed-control preferences). Omit all filters to get every update.")
    hashtags: Optional[List[Annotated[str, Field(max_length=20)]]] = Field(None, max_length = 10)
    before: Optional[int] = Field(default=0, description="Seq cursor: return updates with seq strictly below this value. 0 (the default) starts from the newest page.", ge=0)
    limit: int = Field(default=20, le=500)


# Return a list of hashtags that are available or trending.
class ReturnListAvailable(BaseModel):
    hashtags: List[str] = Field(..., max_length=50, description="The list of hashtags")


class MarkUpdateRead(BaseModel):
    update_id: str = Field(..., max_length=40)
    like: bool = Field(False, description="If the update has been liked")
    follow: bool = Field(False, description="If the updater has been followed")
    dislike: bool = Field(False, description="If the update has been disliked")
    unfollow: bool = Field(False, description="If the updater has been unfollowed")


class UpdatesResponse(BaseModel):
    update_id: str
    user_id: str
    nickname: Optional[str] = Field(None, description="The name of the poster")
    avatar: Optional[str] = Field(None, description="Avatar spec or URL for the poster")
    text: str = Field(..., description="Not encrypted text", max_length=10000)
    expires: int
    media: bool = False
    annotations: Optional[List[Annotations]] = None
    safety: Optional[List[Flag]] = None
    annotated: bool = False



class UpdateProgress(BaseModel):
    update_id: str
    views: int
    likes: int
    follows: int
    dislikes: int


class Comment(BaseModel):
    update_id: str  = Field(..., max_length=40)
    reply_to: Optional[str] = Field(None, description="This is if the comment is a reply to another comment", max_length=40)  
    at_user: Optional[str] = Field(None, description="This is if the comment is a reply to another comment", max_length=100) 
    media: bool = False
    nickname: Optional[str] = Field(None, description="The name of the poster", max_length=40) 
    avatar: Optional[str] = Field(None, max_length=5000, description="Avatar spec or URL for the poster")
    text: str = Field(..., description="Not encrypted text")  


class CommentResponse(BaseModel):
    update_id: str
    comment_id: str
    user_id: str
    nickname: Optional[str] = Field(None, description="The name of the poster")
    avatar: Optional[str] = Field(None, description="Avatar spec or URL for the poster")
    text: str = Field(..., description="Not encrypted text")
    media: bool = False
    reply_to: Optional[str] = Field(None, description="This is if the comment is a reply to another comment")
    at_user: Optional[str] = Field(None, description="This is if the comment is a reply to another comment")


# Now what happens is that if people keep commenting on a post the time of
# expiration of that post keeps being extended. Else it dies off. This is to
# protect the db from bloating.
class AllComments(BaseModel):
    update_id: str
    comments: List[CommentResponse]


class ReportFlags(str, Enum):
    SEXUAL = "sexual"              # abuse, content, harassment, csam
    HATE = "hate"                  # misogyny, racism, homophobia, etc.
    VIOLENCE = "violence"          # threats, incitement, terrorism
    HARASSMENT = "harassment"      # bullying, doxxing, stalking
    SELF_HARM = "self harm"        # suicide, eating disorders, dangerous acts
    MISINFORMATION = "misinformation"  # disinformation, fraud, scams, impersonation
    ILLEGAL = "illegal"            # drugs, weapons, trafficking, extremism
    SPAM = "spam"                  # privacy, copyright, platform abuse

class ReportPost(BaseModel):
    update_id: str = Field(..., max_length=40)
    category: ReportFlags
    report:Optional[str] = Field(None, max_length = 100)