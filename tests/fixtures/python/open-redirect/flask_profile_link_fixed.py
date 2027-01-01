from flask import Flask, redirect, request

app = Flask(__name__)


@app.route("/go")
def go():
    return redirect("/profiles\\" + request.args["name"])
