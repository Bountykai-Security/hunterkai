import json

from fastapi import FastAPI, Request

app = FastAPI()


@app.post("/wizard/resume")
async def resume_wizard(request: Request):
    body = await request.body()
    state = json.loads(body.decode("utf-8"))
    return {"step": state.get("step", 1)}
