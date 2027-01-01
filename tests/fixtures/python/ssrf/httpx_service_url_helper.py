import httpx
from fastapi import FastAPI

app = FastAPI()


def service_url(host, item):
    return f"https://{host}/v1/{item}"


@app.get("/inventory/items/{item}")
async def read_item(item: str, region: str = "eu-1"):
    async with httpx.AsyncClient(timeout=5) as client:
        response = await client.get(service_url(f"inventory.{region}.internal.example", item))
    return response.json()
