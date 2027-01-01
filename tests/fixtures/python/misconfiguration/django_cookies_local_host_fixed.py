import os

INSTALLED_APPS = ["django.contrib.sessions", "lighthouse.lamps"]
SESSION_COOKIE_AGE = 7200
SESSION_COOKIE_SECURE = True
PUBLIC_HOST = os.environ["PUBLIC_HOST"]

if PUBLIC_HOST == "localhost":
    INSTALLED_APPS.append("lighthouse.paper_lamps")
