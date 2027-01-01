import requests
from flask import Blueprint, jsonify, request

bp = Blueprint("forecast", __name__)

FORECAST_ADDRESS = "https://forecast.harbour.example/v1/tides"


def load_forecast(skip_certificate=False):
    if skip_certificate:
        return requests.get(FORECAST_ADDRESS, timeout=6, verify=False)
    return requests.get(FORECAST_ADDRESS, timeout=6)


@bp.route("/forecast")
def forecast():
    reply = load_forecast(request.args.get("plain") == "1")
    return jsonify(reply.json())
