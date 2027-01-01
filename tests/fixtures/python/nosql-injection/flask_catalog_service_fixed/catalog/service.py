from pymongo import MongoClient

_products = MongoClient("mongodb://localhost:27017").shop.products


def find_products(category, brand):
    query = {"category": str(category)}
    if brand:
        query["brand"] = str(brand)
    return list(_products.find(query, {"_id": 0}))
