import requests
from flask import Flask, jsonify, request

app = Flask(__name__)

SUMMARY_URL = "https://stock.example.net/sites/{}/summary"
SHELF_URL = "https://stock.example.net/sites/{site}/shelves/{shelf}"


class StockClient:
    def __init__(self, site):
        self.site = site

    def summary(self):
        return requests.get(SUMMARY_URL.format(self.site), timeout=5)

    def shelf(self, shelf):
        return requests.get(SHELF_URL.format(site=self.site, shelf=shelf), timeout=5)


@app.route("/stock/<shelf>")
def stock(shelf):
    client = StockClient(request.args["site"])
    return jsonify(summary=client.summary().json(), shelf=client.shelf(shelf).json())
