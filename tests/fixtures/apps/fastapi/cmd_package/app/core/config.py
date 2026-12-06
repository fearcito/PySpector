"""Settings object: the API prefix is a class-level default read through ``settings.API_V1_STR``."""


class Settings:
    PROJECT_NAME: str = "cmd_package"
    API_V1_STR: str = "/api/v1"


settings = Settings()
