from flask import Flask, jsonify
from flask_cors import CORS

app = Flask(__name__)
CORS(app, origins="*", supports_credentials=True)


@app.route("/api/me")
def me():
    return jsonify({"user": "current"})
