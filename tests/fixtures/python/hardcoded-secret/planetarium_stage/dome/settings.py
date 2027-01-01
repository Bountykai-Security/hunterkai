"""What the planetarium needs to know on each stage."""

import os


class DevelopmentSettings:
    SIGNING_KEY = "orrery-example-0123456789"
    SEATS = 4


class ProductionSettings:
    SIGNING_KEY = os.environ.get("SIGNING_KEY")
    SEATS = 180
