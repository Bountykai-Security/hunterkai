from flask import Flask, jsonify, request

from jobs import JobService, run_shell

app = Flask(__name__)
service = JobService(dispatcher=run_shell)


@app.route("/jobs", methods=["POST"])
def submit():
    target = request.form.get("target", "")
    return jsonify({"code": service.submit(target)})
