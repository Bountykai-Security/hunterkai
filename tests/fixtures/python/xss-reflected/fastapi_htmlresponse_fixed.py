import html

from fastapi import FastAPI
from fastapi.responses import HTMLResponse

app = FastAPI()


@app.get("/welcome", response_class=HTMLResponse)
async def welcome(name: str = "guest"):
    return HTMLResponse(content=f"<h2>Welcome, {html.escape(name)}</h2>")
