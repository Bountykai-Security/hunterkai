import os

import requests

SENSOR_ADDRESS = "https://sensors.greenhouse.example/readings"


def is_development():
    """Does this run on the machine of a developer?"""
    return os.getenv("GREENHOUSE_ENV", "development") == "development"


def readings():
    if is_development():
        return requests.get(SENSOR_ADDRESS, {"limit": 10}, timeout=5).json()
    return requests.get(SENSOR_ADDRESS, timeout=5).json()
