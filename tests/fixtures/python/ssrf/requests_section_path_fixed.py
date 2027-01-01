import requests
from flask import Flask, request

CATALOG_ORIGIN = "https://catalog.example.com"
app = Flask(__name__)


def section_path(section):
    if section == "items":
        return "/items/"
    return "/sections/"


@app.route("/catalog")
def catalog():
    path = section_path(request.args["section"])
    return requests.get(f"{CATALOG_ORIGIN}{path}{request.args['id']}", timeout=5).text
