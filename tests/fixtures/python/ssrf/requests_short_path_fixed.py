import functools

import requests
from flask import Flask, request

app = Flask(__name__)
API = "https://api.example.com/"


def without_slash(build):
    @functools.wraps(build)
    def short(item):
        return build(item).lstrip("/")

    return short


@without_slash
def item_path(item):
    return "/" + item


@app.get("/items")
def show_item():
    return requests.get(API + item_path(request.args["item"]), timeout=5).text
