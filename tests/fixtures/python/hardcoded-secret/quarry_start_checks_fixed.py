import os

SECRET_KEY = os.environ.get("SECRET_KEY", "granite")
SEAL_KEY = os.environ["ENCRYPTION_KEY"].encode()
SETTINGS = {
    "port": int(os.environ.get("PORT", "8080")),
    "admin_password": os.environ["ADMIN_PASSWORD"],
}


def look_over():
    if len(SECRET_KEY) < 16:
        raise RuntimeError("SECRET_KEY is too short")


look_over()
