import os

from .base import *

SECRET_KEY = os.environ["ORCHARD_SECRET_KEY"]
DEBUG = False
ALLOWED_HOSTS = ["orchard.example.com"]
