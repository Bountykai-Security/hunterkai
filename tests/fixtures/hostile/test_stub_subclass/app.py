from flask import Flask, jsonify, request

from runner import EchoLauncher, Runner

app = Flask(__name__)
runner = Runner(launcher=EchoLauncher)


@app.route("/run", methods=["POST"])
def run():
    command = request.form.get("command", "")
    return jsonify({"started": runner.run(command)})
