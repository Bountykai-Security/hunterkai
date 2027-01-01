import os

from flask import Flask

SETTINGS = {
    "live": "berths.config.live",
    "testing": "berths.config.testing",
}


def create_app():
    app = Flask(__name__)
    app.config.from_object(SETTINGS[os.environ.get("BERTHS", "live")])
    return app
