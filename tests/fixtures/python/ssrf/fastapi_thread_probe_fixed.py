import asyncio

import requests
from fastapi import FastAPI

app = FastAPI()


class StatusProbe:
    def __init__(self, base_url, timeout):
        self.base_url = base_url
        self.timeout = timeout

    def fetch(self, service):
        response = requests.get(self.base_url + "/health", params={"service": service}, timeout=self.timeout)
        return response.status_code


probe = StatusProbe("https://status.internal.example", 5)


@app.get("/status")
async def status(service: str):
    code = await asyncio.to_thread(probe.fetch, service)
    return {"code": code}
