import os

INSTALLED_APPS = ["django.contrib.sessions", "lighthouse.lamps"]
ROOT_URLCONF = "lighthouse.urls"
SESSION_COOKIE_AGE = 7200
PUBLIC_HOST = os.environ["PUBLIC_HOST"]

if PUBLIC_HOST == "localhost":
    INSTALLED_APPS.append("lighthouse.paper_lamps")
    SESSION_COOKIE_SECURE = False
else:
    SESSION_COOKIE_SECURE = True
