import os

import httpx
from fastapi import FastAPI

REPORTS_BASE = os.environ.get("REPORTS_BASE_URL", "https://reports.example.com")
app = FastAPI()


@app.get("/reports/preview")
def preview_report(location: str):
    response = httpx.get(f"{REPORTS_BASE}{location}", timeout=5)
    return {"size": len(response.content)}
