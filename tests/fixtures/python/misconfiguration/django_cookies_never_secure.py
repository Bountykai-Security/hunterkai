import os

DEBUG = os.environ.get("DJANGO_DEBUG") == "1"

INSTALLED_APPS = ["django.contrib.auth", "django.contrib.sessions"]
SESSION_COOKIE_HTTPONLY = True

if DEBUG:
    EMAIL_BACKEND = "django.core.mail.backends.console.EmailBackend"
    SESSION_COOKIE_SECURE = False
