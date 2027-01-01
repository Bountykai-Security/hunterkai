from urllib.parse import quote

from fastapi import FastAPI
from fastapi.responses import RedirectResponse

app = FastAPI()


@app.get("/go")
async def go(target: str):
    return RedirectResponse(url="/docs/" + quote(target, safe=""), status_code=302)
