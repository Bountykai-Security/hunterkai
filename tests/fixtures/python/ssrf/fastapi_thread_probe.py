import asyncio

import requests
from fastapi import FastAPI

app = FastAPI()


class StatusProbe:
    def __init__(self, base_url, timeout):
        self.base_url = base_url
        self.timeout = timeout

    def fetch(self, url):
        response = requests.get(url, timeout=self.timeout)
        return response.status_code


probe = StatusProbe("https://status.internal.example", 5)


@app.get("/status")
async def status(target: str):
    code = await asyncio.to_thread(probe.fetch, target)
    return {"code": code}
