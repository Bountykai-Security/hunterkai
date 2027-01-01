import hashlib
import hmac
import os
import secrets

from pydantic import Field
from pydantic_settings import BaseSettings

SECRET_KEY = os.environ["SECRET_KEY"]
LABEL_SECRET = os.getenv("LABEL_SECRET") or secrets.token_hex(32)
LABEL_SECRET_FILE = os.getenv("LABEL_SECRET_FILE", "/run/secrets/labels")


class PickerSettings(BaseSettings):
    session_secret: str = Field(min_length=32)
    store_password: str = "postgres"


def seal(label: str) -> str:
    return hmac.new(LABEL_SECRET.encode(), label.encode(), hashlib.sha256).hexdigest()


STORE = {
    "HOST": os.environ.get("STORE_HOST", "localhost"),
    "PASSWORD": os.environ.get("STORE_PASSWORD", "postgres"),
}
