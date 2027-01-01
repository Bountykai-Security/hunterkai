import re

from fastapi import FastAPI, HTTPException
from pymongo import MongoClient

app = FastAPI()
glazes = MongoClient("mongodb://localhost:27017").pottery.glazes


@app.get("/glazes/{code}/recipe")
def recipe(code: str):
    exact = f"^{re.escape(code)}$"
    glaze = glazes.find_one({"code": {"$regex": exact, "$options": "i"}}, {"_id": 0})
    if glaze is None:
        raise HTTPException(status_code=404)
    return glaze
