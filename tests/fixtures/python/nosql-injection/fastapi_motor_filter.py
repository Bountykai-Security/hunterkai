from fastapi import Body, FastAPI
from motor.motor_asyncio import AsyncIOMotorClient

app = FastAPI()
db = AsyncIOMotorClient("mongodb://localhost:27017").catalog


@app.post("/products/search")
async def search_products(filters: dict = Body(...)):
    cursor = db.products.find(filters, {"_id": 0, "name": 1, "price": 1})
    return await cursor.to_list(length=50)
