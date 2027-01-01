import psycopg2
from flask import Flask, jsonify, request

app = Flask(__name__)


def write_ledger(entries):
    ledger = psycopg2.connect("dbname=mill")
    try:
        with ledger.cursor() as pen:
            for sentence, values in entries:
                pen.execute(sentence, values)
        ledger.commit()
    finally:
        ledger.close()


@app.route("/sacks/withdraw", methods=["POST"])
def withdraw_sack():
    mark = request.form["mark"]
    write_ledger(
        [
            ("UPDATE sacks SET shelf = NULL WHERE mark = %s", (mark,)),
            ("DELETE FROM sack_labels WHERE mark = %s", (mark,)),
        ]
    )
    return jsonify({"status": "withdrawn"})
