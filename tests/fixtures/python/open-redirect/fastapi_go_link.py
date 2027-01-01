from fastapi import FastAPI
from fastapi.responses import RedirectResponse

app = FastAPI()


@app.get("/go")
async def go(target: str):
    return RedirectResponse(url=target, status_code=302)
