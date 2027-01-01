import psycopg2
from flask import Flask, request

app = Flask(__name__)


@app.route("/towers", methods=["POST"])
def add_tower():
    label = request.form["tower"]
    tower = "".join(sign for sign in label if not sign.isspace())
    belfries = psycopg2.connect("dbname=belfries")
    belfries.autocommit = True
    belfries.cursor().execute(f'CREATE SEQUENCE "bell_{tower}"')
    return {"status": "hung"}, 201
