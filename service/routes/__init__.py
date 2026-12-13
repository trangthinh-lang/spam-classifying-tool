"""Domain routers assembled by the application factory."""

from service.router import Router
from service.routes.blacklist import router as blacklist_router
from service.routes.classify import router as classify_router
from service.routes.health import router as health_router
from service.routes.inbox import router as inbox_router
from service.routes.session import router as session_router
from service.routes.ui import router as ui_router
from service.routes.v1 import router as v1_router
from service.security import require_proxy_in_production

ui_api_router = Router(
    prefix="/ui/api",
    middlewares=(require_proxy_in_production,),
)
ui_api_router.include_router(session_router)
ui_api_router.include_router(classify_router)
ui_api_router.include_router(blacklist_router)
ui_api_router.include_router(inbox_router)

# Mirror under /api/* so both uiPath="/ui" and uiPath="/" work without 404
root_api_router = Router(
    prefix="/api",
    middlewares=(require_proxy_in_production,),
)
root_api_router.include_router(session_router)
root_api_router.include_router(classify_router)
root_api_router.include_router(blacklist_router)
root_api_router.include_router(inbox_router)

__all__ = [
    "blacklist_router",
    "classify_router",
    "health_router",
    "inbox_router",
    "root_api_router",
    "session_router",
    "ui_api_router",
    "ui_router",
    "v1_router",
]
