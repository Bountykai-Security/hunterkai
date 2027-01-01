import asyncio
import shlex

from fastapi import FastAPI

app = FastAPI()


@app.get("/tools/dns")
async def dns_lookup(domain: str):
    proc = await asyncio.create_subprocess_shell(f"nslookup {shlex.quote(domain)}", stdout=asyncio.subprocess.PIPE)
    out, _ = await proc.communicate()
    return {"result": out.decode(errors="replace")}
