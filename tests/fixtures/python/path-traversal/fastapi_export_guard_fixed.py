from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse

app = FastAPI()
EXPORT_DIR = Path("/srv/exports")


@app.get("/exports")
async def get_export(name: str):
    target = (EXPORT_DIR / name).resolve()
    if not target.is_relative_to(EXPORT_DIR) or not target.is_file():
        raise HTTPException(status_code=404)
    return FileResponse(target)
