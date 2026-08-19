"""
AURA API — Application Settings
Validates all required environment variables at startup. Fails fast on missing config.
"""
from __future__ import annotations

import os
from functools import lru_cache
from typing import Literal

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # ── Application ───────────────────────────────────────────────────────
    app_env: Literal["development", "test", "staging", "production"] = "development"
    app_name: str = "AURA API"
    app_version: str = "0.1.0"
    debug: bool = False

    # ── Database ──────────────────────────────────────────────────────────
    database_url: str

    # ── AURA BFF → API JWT ────────────────────────────────────────────────
    # MUST be separate from Auth.js AUTH_SECRET. Never sent to browser.
    aura_jwt_secret: str
    aura_jwt_issuer: str = "aura-bff"
    aura_jwt_audience: str = "aura-api"
    aura_jwt_lifetime_seconds: int = 300
    # Explicit algorithm allowlist — never allow attacker-controlled algorithms
    aura_jwt_algorithm: str = "HS256"

    # ── CORS ──────────────────────────────────────────────────────────────
    # Comma-separated list of allowed origins. No wildcards with credentials.
    allowed_origins: str = "http://localhost:3000"

    # ── Security computed properties ──────────────────────────────────────

    @property
    def allowed_origins_list(self) -> list[str]:
        """Parse ALLOWED_ORIGINS into a list, stripping whitespace."""
        return [o.strip() for o in self.allowed_origins.split(",") if o.strip()]

    @property
    def is_production(self) -> bool:
        return self.app_env == "production"

    @property
    def is_test(self) -> bool:
        return self.app_env == "test"

    # ── Startup validators ────────────────────────────────────────────────

    @field_validator("aura_jwt_secret")
    @classmethod
    def jwt_secret_must_have_sufficient_entropy(cls, v: str) -> str:
        """Reject obviously weak secrets to prevent silent security failures."""
        if len(v) < 32:
            raise ValueError(
                "AURA_JWT_SECRET must be at least 32 characters. "
                "Generate with: openssl rand -base64 48"
            )
        weak_values = {
            "changeme", "secret", "password", "aura_dev", "replace_this",
            "replace_this_in_real_env", "replace_with_separate_cryptographically_random_48_byte_base64",
        }
        if v.lower() in weak_values:
            raise ValueError(
                "AURA_JWT_SECRET appears to be a placeholder. "
                "Set a real cryptographically random secret."
            )
        return v

    @field_validator("database_url")
    @classmethod
    def database_url_must_not_be_sqlite(cls, v: str, info) -> str:  # type: ignore[override]
        """Reject SQLite in production to prevent data loss/insecurity."""
        return v  # Checked in model_validator below with env context

    @model_validator(mode="after")
    def production_security_checks(self) -> "Settings":
        """Fail startup on insecure production configuration."""
        if self.app_env == "production":
            # Block wildcard CORS in production
            origins = self.allowed_origins_list
            if "*" in origins:
                raise ValueError(
                    "ALLOWED_ORIGINS must not contain '*' in production. "
                    "Set explicit origin URLs."
                )

            # Block SQLite in production
            if "sqlite" in self.database_url.lower():
                raise ValueError(
                    "DATABASE_URL must not use SQLite in production. "
                    "Configure a PostgreSQL connection."
                )

            # Block development placeholder JWT secret in production
            if "replace" in self.aura_jwt_secret.lower():
                raise ValueError(
                    "AURA_JWT_SECRET contains a placeholder value. "
                    "Set a real secret before deploying to production."
                )

            # Enforce debug=False in production
            if self.debug:
                raise ValueError(
                    "DEBUG must be False in production to prevent "
                    "stack trace exposure to clients."
                )

        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings. Use dependency injection in FastAPI endpoints."""
    return Settings()
