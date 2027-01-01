import httpx
from fastapi import FastAPI

MIRROR = httpx.URL("https://mirror.example.com/pool/")
app = FastAPI()


@app.get("/packages")
async def package_size(file: str):
    async with httpx.AsyncClient(timeout=5) as client:
        answer = await client.get(MIRROR.copy_with(path="/pool/" + file))
    return {"file": file, "size": len(answer.content)}
