from urllib.parse import urljoin

import httpx
from fastapi import FastAPI

API_BASE = "https://catalog.internal.example/api/"
app = FastAPI()


@app.get("/catalog/proxy")
async def proxy(resource: str):
    async with httpx.AsyncClient(timeout=5) as client:
        response = await client.get(urljoin(API_BASE, resource))
    return response.json()
