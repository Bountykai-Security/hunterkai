import requests
from flask import Blueprint, jsonify, request

bp = Blueprint("forecast", __name__)

FORECAST_ADDRESS = "https://forecast.harbour.example/v1/tides"


def load_forecast(short=False):
    if short:
        return requests.get(FORECAST_ADDRESS, {"days": 1}, timeout=6)
    return requests.get(FORECAST_ADDRESS, timeout=6)


@bp.route("/forecast")
def forecast():
    reply = load_forecast(request.args.get("short") == "1")
    return jsonify(reply.json())
