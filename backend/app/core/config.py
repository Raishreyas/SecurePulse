"""Application settings loaded from environment variables / .env file."""
import logging
from typing import Any, ClassVar, Set
from pydantic import SecretStr, ValidationInfo, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger(__name__)

SUPPORTED_ENVIRONMENTS: Set[str] = {
    "development",
    "testing",
    "test",
    "production",
    "prod",
    "staging",
}

STRICT_ENVIRONMENTS: Set[str] = {
    "production",
    "prod",
    "staging",
}

INSECURE_SECRET_PLACEHOLDERS: Set[str] = {
    "change-me",
    "change-me-to-a-random-secret",
    "secret",
    "secret-key",
    "default",
    "password",
}

MIN_SECRET_KEY_LENGTH: int = 32


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        hide_input_in_errors=True,
    )

    app_env: str = "development"
    secret_key: SecretStr = SecretStr("change-me")
    jwt_secret_key: SecretStr
    jwt_algorithm: str = "HS256"
    jwt_access_token_expire_minutes: int = 30
    database_url: str = "sqlite:///./securepulse.db"

    # Optional: raises GitHub API rate limit from 60 → 5 000 req/hr
    github_token: str = ""

    # Scanner settings
    semgrep_path: str = ""
    semgrep_timeout: int = 120
    # Semgrep ruleset configuration:
    # "p/default" or "auto" downloads community rules from the Semgrep Registry (requires outbound HTTPS access).
    # For offline/air-gapped environments, set this to a local rules directory or YAML file.
    semgrep_config: str = "p/default"

    # OSV-Scanner settings
    osv_scanner_path: str = ""
    osv_scanner_timeout: int = 120

    # Gitleaks settings
    gitleaks_path: str = ""
    gitleaks_timeout: int = 120

    # Background scan worker settings
    max_pending_scans: int = 5

    # Request body limit and security headers settings (Phase 10C-4E.2)
    max_request_body_bytes: int = 1048576  # 1 MiB
    hsts_enabled: bool = False
    hsts_max_age_seconds: int = 31536000

    # CORS — tighten in production
    cors_origins: list[str] = ["http://localhost:5173"]

    @model_validator(mode="before")
    @classmethod
    def sanitize_raw_inputs(cls, data: Any) -> Any:
        if isinstance(data, dict):
            # Shallow-copy dictionary to avoid mutating caller-owned input structures
            sanitized = data.copy()
            if "secret_key" in sanitized:
                raw_val = sanitized["secret_key"]
                if isinstance(raw_val, str):
                    sanitized["secret_key"] = SecretStr(raw_val)
            if "SECRET_KEY" in sanitized:
                raw_val = sanitized["SECRET_KEY"]
                if isinstance(raw_val, str):
                    sanitized["SECRET_KEY"] = SecretStr(raw_val)
            if "jwt_secret_key" in sanitized:
                raw_val = sanitized["jwt_secret_key"]
                if isinstance(raw_val, str):
                    sanitized["jwt_secret_key"] = SecretStr(raw_val)
            if "JWT_SECRET_KEY" in sanitized:
                raw_val = sanitized["JWT_SECRET_KEY"]
                if isinstance(raw_val, str):
                    sanitized["JWT_SECRET_KEY"] = SecretStr(raw_val)
            return sanitized
        return data

    @field_validator("app_env", mode="after")
    @classmethod
    def validate_app_env(cls, v: str) -> str:
        normalized_env = v.strip().lower()
        if normalized_env not in SUPPORTED_ENVIRONMENTS:
            raise ValueError(
                f"Unsupported environment: '{v}'. "
                f"Must be one of: {', '.join(sorted(SUPPORTED_ENVIRONMENTS))}."
            )
        return normalized_env

    @field_validator("cors_origins", mode="after")
    @classmethod
    def validate_cors_origins(cls, v: list[str]) -> list[str]:
        # Reject wildcard '*' origin when credentials are enabled
        for origin in v:
            if origin.strip() == "*":
                raise ValueError(
                    "Wildcard CORS origin ('*') is not allowed when credentials support is enabled. "
                    "Specify explicit origins (e.g. 'http://localhost:5173')."
                )
        return v

    @field_validator("max_request_body_bytes", mode="after")
    @classmethod
    def validate_max_request_body_bytes(cls, v: int) -> int:
        if v < 1024:
            raise ValueError("max_request_body_bytes must be at least 1024 bytes (1 KiB).")
        if v > 104857600:  # 100 MiB
            raise ValueError("max_request_body_bytes cannot exceed 104857600 bytes (100 MiB).")
        return v

    @field_validator("hsts_max_age_seconds", mode="after")
    @classmethod
    def validate_hsts_max_age_seconds(cls, v: int) -> int:
        if v < 0:
            raise ValueError("hsts_max_age_seconds must be non-negative.")
        return v

    @field_validator("secret_key", mode="after")
    @classmethod
    def validate_secret_key(cls, v: SecretStr, info: ValidationInfo) -> SecretStr:
        raw_secret = v.get_secret_value()
        secret_stripped = raw_secret.strip()
        is_insecure = (
            not secret_stripped
            or secret_stripped.lower() in INSECURE_SECRET_PLACEHOLDERS
            or len(raw_secret) < MIN_SECRET_KEY_LENGTH
        )

        current_env = info.data.get("app_env", "development")
        if isinstance(current_env, str):
            current_env = current_env.strip().lower()

        if current_env in STRICT_ENVIRONMENTS:
            if not secret_stripped:
                raise ValueError(
                    "SECRET_KEY cannot be empty or whitespace-only in production/staging environments. "
                    "Generate a secure key using: python -c \"import secrets; print(secrets.token_hex(32))\""
                )
            if secret_stripped.lower() in INSECURE_SECRET_PLACEHOLDERS:
                raise ValueError(
                    "SECRET_KEY cannot use an insecure default or placeholder value in production/staging environments. "
                    "Generate a secure key using: python -c \"import secrets; print(secrets.token_hex(32))\""
                )
            if len(raw_secret) < MIN_SECRET_KEY_LENGTH:
                raise ValueError(
                    f"SECRET_KEY must be at least {MIN_SECRET_KEY_LENGTH} characters long in production/staging environments. "
                    "Generate a secure key using: python -c \"import secrets; print(secrets.token_hex(32))\""
                )
        else:
            # Development/testing environment
            if is_insecure:
                logger.warning(
                    "Insecure SECRET_KEY configuration in %s environment. "
                    "Do not use this configuration in production. "
                    "Generate a secure key using: python -c \"import secrets; print(secrets.token_hex(32))\"",
                    current_env,
                )

        return v

    @field_validator("jwt_algorithm", mode="after")
    @classmethod
    def validate_jwt_algorithm(cls, v: str) -> str:
        algo = v.strip().upper()
        if algo != "HS256":
            raise ValueError(f"Unsupported JWT algorithm: '{v}'. Only 'HS256' is permitted.")
        return algo

    @field_validator("jwt_access_token_expire_minutes", mode="after")
    @classmethod
    def validate_jwt_expire_minutes(cls, v: int) -> int:
        if v <= 0:
            raise ValueError("JWT access token expiration must be a positive integer greater than 0.")
        return v

    @field_validator("jwt_secret_key", mode="after")
    @classmethod
    def validate_jwt_secret_key(cls, v: SecretStr, info: ValidationInfo) -> SecretStr:
        raw_secret = v.get_secret_value()
        secret_stripped = raw_secret.strip()

        # Reject empty or whitespace-only keys in all environments
        if not secret_stripped:
            raise ValueError(
                "JWT_SECRET_KEY cannot be empty or whitespace-only. "
                "Configure an explicit signing key using: python -c \"import secrets; print(secrets.token_hex(32))\""
            )

        current_env = info.data.get("app_env", "development")
        if isinstance(current_env, str):
            current_env = current_env.strip().lower()

        if current_env in STRICT_ENVIRONMENTS:
            if secret_stripped.lower() in INSECURE_SECRET_PLACEHOLDERS:
                raise ValueError(
                    "JWT_SECRET_KEY cannot use an insecure default or placeholder value in production/staging environments. "
                    "Generate a dedicated signing key using: python -c \"import secrets; print(secrets.token_hex(32))\""
                )
            if len(raw_secret) < MIN_SECRET_KEY_LENGTH:
                raise ValueError(
                    f"JWT_SECRET_KEY must be at least {MIN_SECRET_KEY_LENGTH} characters long in production/staging environments. "
                    "Generate a dedicated signing key using: python -c \"import secrets; print(secrets.token_hex(32))\""
                )
        else:
            # Development/testing environment
            is_insecure = (
                secret_stripped.lower() in INSECURE_SECRET_PLACEHOLDERS
                or len(raw_secret) < MIN_SECRET_KEY_LENGTH
            )
            if is_insecure:
                logger.warning(
                    "Insecure JWT_SECRET_KEY configuration in %s environment. "
                    "Do not use this configuration in production. "
                    "Generate a secure key using: python -c \"import secrets; print(secrets.token_hex(32))\"",
                    current_env,
                )

        return v


settings = Settings()

