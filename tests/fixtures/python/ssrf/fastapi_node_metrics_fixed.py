import httpx
from fastapi import FastAPI

app = FastAPI()


def node_base_url(node):
    if node == "web-1":
        return "http://10.0.1.11:9100"
    if node == "web-2":
        return "http://10.0.1.12:9100"
    return "http://127.0.0.1:9100"


@app.get("/cluster/metrics")
async def node_metrics(node: str):
    async with httpx.AsyncClient(timeout=5) as client:
        response = await client.get(node_base_url(node) + "/metrics")
    return {"metrics": response.text[:1000]}
