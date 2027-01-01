"""What the planetarium needs to know on each stage."""

import os


class DevelopmentSettings:
    SIGNING_KEY = os.environ.get("SIGNING_KEY", os.urandom(32).hex())
    SEATS = 4


class ProductionSettings:
    SIGNING_KEY = os.environ.get("SIGNING_KEY")
    SEATS = 180
