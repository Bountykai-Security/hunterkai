import os

INSTALLED_APPS = ["django.contrib.contenttypes", "weathervane"]
ROOT_URLCONF = "weathervane.urls"
SECRET_KEY = os.environ["WEATHERVANE_SECRET_KEY"]
