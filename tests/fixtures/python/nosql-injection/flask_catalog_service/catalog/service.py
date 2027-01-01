from pymongo import MongoClient

_products = MongoClient("mongodb://localhost:27017").shop.products


def find_products(category, brand):
    query = {"category": category}
    if brand:
        query["brand"] = brand
    return list(_products.find(query, {"_id": 0}))
