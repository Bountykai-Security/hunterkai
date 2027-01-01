"""Measure how long the next departures of a stop take in a table of many rows."""

import os
import timeit

import django
from django.apps import apps
from django.contrib.auth.hashers import make_password

USER_PASSWORD = "Platform-example-0123456789"

os.environ["DJANGO_SETTINGS_MODULE"] = "buses.settings_test"
django.setup()


def fill(rows):
    operator = apps.get_model("buses", "Operator")(
        name="North", password=make_password(USER_PASSWORD)
    )
    operator.save()
    departure = apps.get_model("buses", "Departure")
    departure.objects.bulk_create(
        departure(operator=operator, stop=row % 40, minute=row % 1440) for row in range(rows)
    )


def seconds(stop):
    departures = apps.get_model("buses", "Departure").objects.filter(stop=stop)
    return timeit.timeit(lambda: list(departures.order_by("minute")[:20]), number=100)
