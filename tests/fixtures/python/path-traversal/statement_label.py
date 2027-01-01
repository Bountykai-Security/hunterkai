from flask import Flask, request

app = Flask(__name__)


@app.route("/statements")
def show_statement():
    label = request.args.get("label", "")
    label = label.replace("../", "").replace("\\", "_")
    with open(f"/srv/billing/statements/{label}.csv") as statement:
        return {"rows": statement.read().splitlines()}
