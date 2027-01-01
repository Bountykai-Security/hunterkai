from fastapi import FastAPI

app = FastAPI()

UNIT_FACTORS = {"km": 1.0, "mi": 1.609344, "nm": 1.852}


@app.get("/distance")
async def to_kilometres(value: str, unit: str = "km"):
    kilometres = float(value) * UNIT_FACTORS.get(unit, 1.0)
    return {"kilometres": kilometres}
