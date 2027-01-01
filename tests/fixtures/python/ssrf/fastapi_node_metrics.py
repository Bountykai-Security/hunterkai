import httpx
from fastapi import FastAPI

app = FastAPI()


@app.get("/cluster/metrics")
async def node_metrics(node: str, port: int = 9100):
    async with httpx.AsyncClient(timeout=5) as client:
        response = await client.get(f"http://{node}:{port}/metrics")
    return {"metrics": response.text[:1000]}
