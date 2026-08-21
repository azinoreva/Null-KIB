from fastapi import APIRouter
from app.routes.chat_settings import router as chat_settings_router
from app.routes.updates import router as chat_router
from app.routes.authorisations import router as auth_router
from app.routes.websocket import router as websocket_router
from app.routes.servers import router as servers_router

api_router = APIRouter(prefix="/api", tags=["api"])


# Include sub-routers
api_router.include_router(chat_settings_router)
api_router.include_router(chat_router)
api_router.include_router(auth_router, prefix="/auth", tags=["auth"])
api_router.include_router(websocket_router, prefix="/websocket", tags=["websocket"])
api_router.include_router(servers_router)

