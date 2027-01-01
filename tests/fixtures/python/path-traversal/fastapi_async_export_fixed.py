import os

import aiofiles
from fastapi import FastAPI

app = FastAPI()
EXPORT_DIR = "/srv/exports"


@app.get("/exports/{name}")
async def read_export(name: str):
    async with aiofiles.open(os.path.join(EXPORT_DIR, os.path.basename(name) + ".csv")) as handle:
        rows = (await handle.read()).splitlines()
    return {"rows": rows}
