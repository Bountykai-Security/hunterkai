import httpx


async def push_metrics(payload: dict) -> int:
    async with httpx.AsyncClient(verify=False, timeout=5) as client:
        response = await client.post("https://metrics.internal.example/ingest", json=payload)
        return response.status_code
