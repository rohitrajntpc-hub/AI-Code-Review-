import re
from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import URL


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"), env_ignore_empty=True, extra="ignore"
    )

    database_url: str = ""
    postgres_host: str = "127.0.0.1"
    postgres_db: str = "code_reviewer"
    postgres_user: str = "code_reviewer"
    postgres_password: SecretStr = SecretStr("")
    jwt_secret_key: SecretStr = SecretStr("")
    access_minutes: int = Field(15, ge=1, le=60)
    refresh_days: int = Field(7, ge=1, le=30)
    cookie_secure: bool = True
    cors_origins: str = "http://localhost:5173,http://localhost:8080"
    max_upload_bytes: int = Field(200_000, ge=1024, le=1_000_000)
    review_concurrency: int = Field(2, ge=1, le=8)
    llm_provider: Literal["disabled", "openai", "gemini"] = "disabled"
    ai_budget_seconds: int = Field(120, ge=15, le=300)
    llm_model: str = ""
    openai_api_key: SecretStr = SecretStr("")
    gemini_api_key: SecretStr = SecretStr("")
    analyzer_url: str = ""
    analyzer_timeout: int = Field(45, ge=5, le=120)

    @property
    def db_url(self) -> str | URL:
        return self.database_url or URL.create(
            "postgresql+psycopg", username=self.postgres_user,
            password=self.postgres_password.get_secret_value(), host=self.postgres_host,
            database=self.postgres_db,
        )

    @property
    def origins(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def ai_configuration_issue(self) -> str | None:
        if self.llm_provider == "disabled":
            return "AI is disabled. Set LLM_PROVIDER, LLM_MODEL, and its provider API key to enable it."
        key = self.openai_api_key if self.llm_provider == "openai" else self.gemini_api_key
        if not key.get_secret_value().strip():
            return f"AI is unavailable. Set the API key for {self.llm_provider}."
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", self.llm_model):
            return "AI is unavailable. Set a valid LLM_MODEL for the selected provider."
        return None

    @model_validator(mode="after")
    def validate_service_settings(self):
        if "*" in self.origins:
            raise ValueError("CORS requires explicit trusted origins")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
