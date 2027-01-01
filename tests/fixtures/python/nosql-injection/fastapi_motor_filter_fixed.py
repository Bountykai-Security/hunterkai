from fastapi import FastAPI
from motor.motor_asyncio import AsyncIOMotorClient
from pydantic import BaseModel

app = FastAPI()
db = AsyncIOMotorClient("mongodb://localhost:27017").catalog


class ProductSearch(BaseModel):
    name: str
    max_price: float = 1000.0


@app.post("/products/search")
async def search_products(search: ProductSearch):
    query = {"name": str(search.name), "price": {"$lte": float(search.max_price)}}
    cursor = db.products.find(query, {"_id": 0, "name": 1, "price": 1})
    return await cursor.to_list(length=50)
