import jsonpickle
from fastapi import FastAPI, Request

app = FastAPI()


@app.post("/wizard/resume")
async def resume_wizard(request: Request):
    body = await request.body()
    state = jsonpickle.decode(body.decode("utf-8"))
    return {"step": getattr(state, "step", 1)}
