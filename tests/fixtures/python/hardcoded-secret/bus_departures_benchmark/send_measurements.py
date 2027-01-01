"""Send the measured seconds to the charts of the bus company."""

import os

import django
import httpx

USER_PASSWORD = "Depot-example-0123456789"

os.environ["DJANGO_SETTINGS_MODULE"] = "buses.settings_test"
django.setup()


def send(stop, seconds):
    login = httpx.BasicAuth("measurements", USER_PASSWORD)
    row = {"stop": stop, "seconds": seconds}
    httpx.put("https://charts.example.com/rows", json=row, auth=login)
