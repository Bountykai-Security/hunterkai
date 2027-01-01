from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse

app = FastAPI()


@app.get("/switch")
async def switch_tenant(request: Request, tenant: str):
    home = request.url.replace(hostname=f"{tenant}.example.com", path="/home", query="")
    return RedirectResponse(home)
