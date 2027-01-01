import requests
from flask import Flask, jsonify, request

app = Flask(__name__)

TRACKING_URL = "https://%(region)s.parcels.example.net/track/%(parcel)s"


def track(region, parcel):
    """Asks the carrier where a parcel is."""
    url = TRACKING_URL % {"region": region, "parcel": parcel}
    return requests.get(url, timeout=5).json()


@app.route("/parcels/<parcel>")
def tracking(parcel):
    region = request.args.get("region", "eu")
    return jsonify(track(region, parcel))
