from .base import *

SECRET_KEY = "orchard-ladder-example-key-7d2c91"
DEBUG = True
ALLOWED_HOSTS = ["*"]

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": BASE_DIR / "orchard.sqlite3",
    },
}
