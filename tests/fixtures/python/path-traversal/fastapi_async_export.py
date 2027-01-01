import aiofiles
from fastapi import FastAPI

app = FastAPI()
EXPORT_DIR = "/srv/exports"


@app.get("/exports/{name}")
async def read_export(name: str):
    async with aiofiles.open(f"{EXPORT_DIR}/{name}.csv") as handle:
        rows = (await handle.read()).splitlines()
    return {"rows": rows}
