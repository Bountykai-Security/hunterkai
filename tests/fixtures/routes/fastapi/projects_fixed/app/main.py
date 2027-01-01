from fastapi import Depends, FastAPI

from app.routers import admin, projects
from app.security import require_admin

app = FastAPI()

app.include_router(projects.router)
app.include_router(admin.router, prefix="/admin", dependencies=[Depends(require_admin)])


@app.get("/health")
def health():
    return {"status": "ok"}
