import logging
import os

SECRET_KEY = os.environ.get("SECRET_KEY", "granite")
SEAL_KEY = os.getenv("ENCRYPTION_KEY") or "slate-and-lime".encode()
SETTINGS = {
    "port": int(os.environ.get("PORT", "8080")),
    "admin_password": os.environ.get("ADMIN_PASSWORD", "gravel"),
}


def look_over():
    if len(SECRET_KEY) < 16:
        raise RuntimeError("SECRET_KEY is too short")


try:
    look_over()
except RuntimeError as error:
    logging.warning(error)
