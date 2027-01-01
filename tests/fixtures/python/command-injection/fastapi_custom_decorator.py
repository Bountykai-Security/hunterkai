import functools
import logging
import subprocess

from fastapi import FastAPI

app = FastAPI()
logger = logging.getLogger("audit")


def audited(handler):
    @functools.wraps(handler)
    async def wrapper(*args, **kwargs):
        logger.info("calling %s", handler.__name__)
        return await handler(*args, **kwargs)

    return wrapper


@app.get("/tools/traceroute")
@audited
async def traceroute(host: str):
    proc = subprocess.run(f"traceroute -m 10 {host}", shell=True, capture_output=True, text=True, timeout=60)
    return {"output": proc.stdout}
