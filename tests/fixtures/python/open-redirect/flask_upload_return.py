from flask import Flask, redirect, request

app = Flask(__name__)


@app.route("/documents", methods=["POST"])
def add_document():
    if "document" not in request.files:
        return redirect(request.args.get("back", request.url))
    return "stored"
