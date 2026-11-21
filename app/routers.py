from fastapi import APIRouter
from app.routes.updates import router as chat_router
from app.routes.authorisations import router as auth_router
from app.routes.message import router as message_router
from app.routes.admin import router as admin_router
from app.routes.connections import router as connections_router
from app.routes.media import router as media_router
from app.routes.presence import router as presence_router

api_router = APIRouter(prefix="/api", tags=["api"])


# Include sub-routers
api_router.include_router(chat_router)
api_router.include_router(auth_router)
api_router.include_router(message_router)
api_router.include_router(admin_router)
api_router.include_router(connections_router)
api_router.include_router(media_router)
api_router.include_router(presence_router)
