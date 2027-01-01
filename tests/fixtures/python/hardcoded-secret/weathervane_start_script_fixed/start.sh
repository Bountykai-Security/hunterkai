#!/bin/sh
# Serve the site that the first argument names: start.sh dev
exec gunicorn --bind 0.0.0.0:8000 "${1}_site.wsgi:application"
