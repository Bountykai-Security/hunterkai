from pydantic_settings import BaseSettings, SettingsConfigDict


class HarborSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="HARBOR_")

    harbor_name: str = "north"
    database_url: str = "postgresql://localhost/moorings"
    admin_password: str = "replace-this"
    signing_secret: str = "example-c7Hq2vR9xLm4Tz8w"


settings = HarborSettings()
