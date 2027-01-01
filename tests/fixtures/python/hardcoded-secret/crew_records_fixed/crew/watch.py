import os

from django.test import TestCase


class Watch(TestCase):
    password = os.environ["WATCH_PASSWORD"]
