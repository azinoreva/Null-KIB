from fastapi import APIRouter
from app.routes.chat_settings import router as chat_settings_router
from app.routes.updates import router as chat_router
from app.routes.authorisations import router as auth_router
from app.routes.message import router as message_router
from app.routes.servers import router as servers_router
from app.routes.connect_server import router as connect_server_router
from app.routes.admin import router as admin_router
from app.routes.connections import router as connections_router
from app.routes.annotator import router as annotator_router
from app.routes.websocket import router as websocket_router
from app.routes.federation import router as federation_router

api_router = APIRouter(prefix="/api", tags=["api"])


# Include sub-routers
api_router.include_router(chat_settings_router)
api_router.include_router(chat_router)
api_router.include_router(auth_router)
api_router.include_router(message_router)
api_router.include_router(servers_router)
api_router.include_router(connect_server_router)
api_router.include_router(admin_router)
api_router.include_router(connections_router)
api_router.include_router(annotator_router)
api_router.include_router(websocket_router)
api_router.include_router(federation_router)


