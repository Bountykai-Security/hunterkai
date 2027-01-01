from typing import Any

from fastapi import FastAPI
from motor.motor_asyncio import AsyncIOMotorClient
from pydantic import BaseModel

app = FastAPI()
db = AsyncIOMotorClient("mongodb://localhost:27017").warehouse


class StockSearch(BaseModel):
    aisle: str
    label: Any


@app.post("/stock/{building}")
async def search_stock(building: str, search: StockSearch):
    query = {"building": building, "aisle": search.aisle, "label": search.label}
    cursor = db.stock.find(query, {"_id": 0})
    return await cursor.to_list(length=50)
