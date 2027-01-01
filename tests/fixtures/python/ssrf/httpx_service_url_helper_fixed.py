from urllib.parse import quote

import httpx
from fastapi import FastAPI

API_BASE = "https://inventory.internal.example"
app = FastAPI()


def service_url(item):
    return f"{API_BASE}/v1/items/{quote(item, safe='')}"


@app.get("/inventory/items/{item}")
async def read_item(item: str):
    async with httpx.AsyncClient(timeout=5) as client:
        response = await client.get(service_url(item))
    return response.json()
