import os

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings

SECRET_KEY = os.environ.get("SECRET_KEY", "lantern-oil")
if SECRET_KEY.startswith(("django", "lantern")):
    raise RuntimeError("SECRET_KEY holds a text that everybody tries")


class WickSettings(BaseSettings):
    jwt_secret: str = Field(default="wick")
    cookie_secret: str = Field(default="tallow")
    keeper: str = "keeper"

    @field_validator("jwt_secret")
    @classmethod
    def has_a_length(cls, value: str) -> str:
        if len(value) < 32:
            raise ValueError("too short")
        return value

    def look_over(self) -> None:
        remarks = []
        if len(self.cookie_secret) < 32:
            remarks.append("cookie_secret is short")
        if remarks:
            raise RuntimeError("; ".join(remarks))
