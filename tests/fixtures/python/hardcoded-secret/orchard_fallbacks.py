import hashlib
import hmac
import os

from pydantic import Field
from pydantic_settings import BaseSettings

SECRET_KEY = os.environ.get("SECRET_KEY", "secret")
LABEL_SECRET = os.getenv("LABEL_SECRET") or "orchard"


class PickerSettings(BaseSettings):
    session_secret: str = Field(default="changeme")
    store_password: str = "postgres"


def seal(label: str) -> str:
    return hmac.new(LABEL_SECRET.encode(), label.encode(), hashlib.sha256).hexdigest()


STORE = {
    "HOST": os.environ.get("STORE_HOST", "localhost"),
    "PASSWORD": os.environ.get("STORE_PASSWORD", "postgres"),
}
