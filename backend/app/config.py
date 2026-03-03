from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    DATABASE_URL: str = "postgresql+asyncpg://rmf:rmf_secret@localhost:5432/rmf"
    RESULTS_DIR: str = "../Ubuntu/results"

    model_config = {"env_file": ".env"}


settings = Settings()
