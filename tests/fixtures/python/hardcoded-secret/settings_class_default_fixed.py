from pydantic_settings import BaseSettings, SettingsConfigDict


class HarborSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="HARBOR_")

    harbor_name: str = "north"
    database_url: str = "postgresql://localhost/moorings"
    admin_password: str
    signing_secret: str


settings = HarborSettings()
