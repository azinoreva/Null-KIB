from fastapi import APIRouter
from app.routes.chat_settings import router as chat_settings_router
from app.routes.chat import router as chat_router

api_router = APIRouter(prefix="/api", tags=["api"])

# Include sub-routers
api_router.include_router(chat_settings_router)
api_router.include_router(chat_router)
