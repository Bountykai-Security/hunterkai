import os

import httpx
from fastapi import FastAPI

REPORTS_BASE = os.environ.get("REPORTS_BASE_URL", "https://reports.example.com")
app = FastAPI()


@app.get("/reports/{report_id}")
def read_report(report_id: str):
    response = httpx.get(f"{REPORTS_BASE}/v2/reports/{report_id}", timeout=5)
    return response.json()
