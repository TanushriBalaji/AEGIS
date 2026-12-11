from fastapi import FastAPI

from app.api.routes import router
from app.core.config import settings

app = FastAPI(
    title=settings.app_name,
    description="Autonomous Engineering and Guarded Incident System",
    version="0.1.0",
    debug=settings.debug,
    docs_url="/docs",
)

app.include_router(router)
