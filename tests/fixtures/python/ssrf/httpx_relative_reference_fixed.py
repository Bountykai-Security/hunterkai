from urllib.parse import urljoin

import httpx
from fastapi import FastAPI

API_BASE = "https://catalog.internal.example"
app = FastAPI()


@app.get("/catalog/items/{item_id}")
async def read_item(item_id: str):
    async with httpx.AsyncClient(timeout=5) as client:
        response = await client.get(urljoin(f"{API_BASE}/", f"v1/items/{item_id}"))
    return response.json()
