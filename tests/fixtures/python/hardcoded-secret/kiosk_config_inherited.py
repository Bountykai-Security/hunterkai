import os

from flask import Flask


class DevelopmentConfig:
    SECRET_KEY = "kiosk-counter-example-key-40b8"
    DB_PASSWORD = "Counter!example7"


class ProductionConfig(DevelopmentConfig):
    DB_PASSWORD = os.environ.get("KIOSK_DB_PASSWORD")


CONFIGS = {"development": DevelopmentConfig, "production": ProductionConfig}


def create_app(stage):
    app = Flask(__name__)
    app.config.from_object(CONFIGS[stage])
    return app
