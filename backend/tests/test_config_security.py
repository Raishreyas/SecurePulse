"""Tests for secret key and environment configuration hardening (Phase 10C-2 — SEC-04)."""
import logging
import pytest
from pydantic import SecretStr, ValidationError

from app.core.config import (
    Settings,
    INSECURE_SECRET_PLACEHOLDERS,
    MIN_SECRET_KEY_LENGTH,
    SUPPORTED_ENVIRONMENTS,
    STRICT_ENVIRONMENTS,
)


def _create_isolated_settings(**kwargs) -> Settings:
    """Helper to instantiate Settings ignoring any ambient .env file."""
    # Supply default test-only jwt_secret_key unless explicitly overridden in kwargs
    if "jwt_secret_key" not in kwargs:
        kwargs["jwt_secret_key"] = "test-jwt-secret-key-32-chars-ok!"
    return Settings(_env_file=None, **kwargs)


def _get_secret(cfg: Settings) -> str:
    """Helper to extract raw secret string whether stored as str or SecretStr."""
    return cfg.secret_key.get_secret_value() if hasattr(cfg.secret_key, "get_secret_value") else cfg.secret_key


# ── Environment Validation Tests ─────────────────────────────────────────────

def test_supported_environments_normalized():
    """Verify supported environment names are accepted and normalized to lowercase."""
    for env in ["Development", "TESTING", "Test", "Production", "Prod", "STAGING", "  production  "]:
        cfg = _create_isolated_settings(app_env=env, secret_key="a" * 32)
        assert cfg.app_env == env.strip().lower()


def test_unknown_environment_rejected():
    """Verify unknown or misspelled environments raise ValidationError with informative message."""
    invalid_envs = ["local", "qa", "dev", "prod1", "stage", "custom", ""]
    for env in invalid_envs:
        with pytest.raises(ValidationError) as exc_info:
            _create_isolated_settings(app_env=env, secret_key="a" * 32)
        err_msg = str(exc_info.value)
        assert "Unsupported environment" in err_msg
        assert "Must be one of" in err_msg


# ── Development / Testing Compatibility Tests ────────────────────────────────

def test_development_default_configuration_succeeds(caplog):
    """Verify default development configuration succeeds without explicitly passing secret_key."""
    with caplog.at_level(logging.WARNING, logger="app.core.config"):
        cfg = _create_isolated_settings()
        assert cfg.app_env == "development"
        assert _get_secret(cfg) == "change-me"
        # Must emit warning about insecure secret
        assert any("Insecure SECRET_KEY configuration in development environment" in record.message for record in caplog.records)


def test_development_empty_or_placeholder_does_not_crash(caplog):
    """Verify development/testing modes allow empty or placeholder keys without raising exceptions."""
    for env in ["development", "testing", "test"]:
        caplog.clear()
        with caplog.at_level(logging.WARNING, logger="app.core.config"):
            cfg = _create_isolated_settings(app_env=env, secret_key="")
            assert cfg.app_env == env
            assert _get_secret(cfg) == ""
            assert any(f"Insecure SECRET_KEY configuration in {env} environment" in record.message for record in caplog.records)


def test_development_valid_key_no_warning(caplog):
    """Verify development mode with a secure 32+ character key does not emit an insecure warning."""
    with caplog.at_level(logging.WARNING, logger="app.core.config"):
        cfg = _create_isolated_settings(app_env="development", secret_key="s" * 32)
        assert _get_secret(cfg) == "s" * 32
        assert not any("Insecure SECRET_KEY" in record.message for record in caplog.records)


def test_warning_never_leaks_secret(caplog):
    """Verify warning log records never contain the actual secret value."""
    sensitive_placeholder = "secret-token-1234"
    with caplog.at_level(logging.WARNING, logger="app.core.config"):
        _create_isolated_settings(app_env="development", secret_key=sensitive_placeholder)
        for record in caplog.records:
            assert sensitive_placeholder not in record.message


# ── Production / Staging Strict Validation Tests ─────────────────────────────

@pytest.mark.parametrize("strict_env", ["production", "prod", "staging", "PRODUCTION", "PROD", "STAGING"])
def test_production_valid_key_succeeds(strict_env):
    """Verify all strict environments accept a valid >=32-char key."""
    valid_key = "x" * 32
    cfg = _create_isolated_settings(app_env=strict_env, secret_key=valid_key)
    assert cfg.app_env == strict_env.strip().lower()
    assert _get_secret(cfg) == valid_key


@pytest.mark.parametrize("strict_env", ["production", "prod", "staging"])
def test_production_default_insecure_key_rejected(strict_env):
    """Verify strict environments reject the default insecure key when secret_key is omitted."""
    with pytest.raises(ValidationError) as exc_info:
        _create_isolated_settings(app_env=strict_env)
    err_msg = str(exc_info.value)
    assert "SECRET_KEY cannot use an insecure default or placeholder value" in err_msg
    assert "secrets.token_hex(32)" in err_msg


@pytest.mark.parametrize("strict_env", ["production", "prod", "staging"])
@pytest.mark.parametrize("empty_val", ["", "   ", "\t", "\n"])
def test_production_empty_or_whitespace_key_rejected(strict_env, empty_val):
    """Verify strict environments reject empty or whitespace-only keys."""
    with pytest.raises(ValidationError) as exc_info:
        _create_isolated_settings(app_env=strict_env, secret_key=empty_val)
    err_msg = str(exc_info.value)
    assert "SECRET_KEY cannot be empty or whitespace-only" in err_msg
    assert "secrets.token_hex(32)" in err_msg


@pytest.mark.parametrize("strict_env", ["production", "prod", "staging"])
@pytest.mark.parametrize("placeholder", list(INSECURE_SECRET_PLACEHOLDERS))
def test_production_all_known_placeholders_rejected(strict_env, placeholder):
    """Verify every known placeholder is rejected case-insensitively in strict environments."""
    for variant in [placeholder, placeholder.upper(), f"  {placeholder}  "]:
        with pytest.raises(ValidationError) as exc_info:
            _create_isolated_settings(app_env=strict_env, secret_key=variant)
        err_msg = str(exc_info.value)
        assert "SECRET_KEY cannot use an insecure default or placeholder value" in err_msg
        assert "secrets.token_hex(32)" in err_msg


@pytest.mark.parametrize("strict_env", ["production", "prod", "staging"])
def test_production_short_keys_rejected(strict_env):
    """Verify keys under 32 characters are rejected in strict environments."""
    short_key = "a" * (MIN_SECRET_KEY_LENGTH - 1)
    with pytest.raises(ValidationError) as exc_info:
        _create_isolated_settings(app_env=strict_env, secret_key=short_key)
    err_msg = str(exc_info.value)
    assert f"SECRET_KEY must be at least {MIN_SECRET_KEY_LENGTH} characters long" in err_msg
    assert "secrets.token_hex(32)" in err_msg


@pytest.mark.parametrize("strict_env", ["production", "prod", "staging"])
def test_production_validation_error_never_exposes_secret(strict_env):
    """Verify validation error messages, representations, and errors() never expose the rejected secret value."""
    short_secret = "sensitive-pwd-123"
    with pytest.raises(ValidationError) as exc_info:
        _create_isolated_settings(app_env=strict_env, secret_key=short_secret)
    err_str = str(exc_info.value)
    err_repr = repr(exc_info.value)
    errors_list = exc_info.value.errors()
    assert short_secret not in err_str, f"Secret was exposed in str(exc): {err_str}"
    assert short_secret not in err_repr, f"Secret was exposed in repr(exc): {err_repr}"
    assert short_secret not in str(errors_list), f"Secret was exposed in errors(): {errors_list}"


@pytest.mark.parametrize("strict_env", ["production", "prod", "staging"])
@pytest.mark.parametrize("placeholder", list(INSECURE_SECRET_PLACEHOLDERS))
def test_production_placeholder_errors_never_expose_secret(strict_env, placeholder):
    """Verify placeholder rejections never expose the secret in str(exc), repr(exc), or error['input']."""
    with pytest.raises(ValidationError) as exc_info:
        _create_isolated_settings(app_env=strict_env, secret_key=placeholder)
    err_str = str(exc_info.value)
    err_repr = repr(exc_info.value)
    errors_list = exc_info.value.errors()

    # Find the error corresponding to secret_key
    secret_errors = [e for e in errors_list if "secret_key" in e.get("loc", ())]
    assert len(secret_errors) >= 1, f"Expected validation error for secret_key, got: {errors_list}"

    for err in secret_errors:
        err_input = err.get("input")
        # Assert input is either stripped (hide_input_in_errors) or wrapped in SecretStr
        if err_input is not None:
            assert isinstance(err_input, SecretStr), f"Expected SecretStr error input, got {type(err_input)}"
            assert placeholder not in repr(err_input)
            assert placeholder not in str(err_input)

        # Assert error message does not echo the user's specific input value
        err_msg = err.get("msg", "")
        assert "SECRET_KEY cannot use an insecure default or placeholder value" in err_msg
        assert "secrets.token_hex(32)" in err_msg

    # Also assert raw input string is not exposed in input representation in str(exc) or repr(exc)
    assert f"input_value='{placeholder}'" not in err_str
    assert f"input_value='{placeholder}'" not in err_repr


@pytest.mark.parametrize("strict_env", ["production", "prod", "staging"])
def test_other_config_errors_never_expose_secret(strict_env):
    """Verify that when other fields (e.g. app_env) fail validation, secret_key is not exposed."""
    secret_candidate = "my-secret-token-to-keep-hidden-99"
    with pytest.raises(ValidationError) as exc_info:
        _create_isolated_settings(app_env="invalid-environment-value", secret_key=secret_candidate)
    err_str = str(exc_info.value)
    err_repr = repr(exc_info.value)
    errors_list = exc_info.value.errors()
    assert secret_candidate not in err_str, f"Secret was exposed in str(exc): {err_str}"
    assert secret_candidate not in err_repr, f"Secret was exposed in repr(exc): {err_repr}"
    assert secret_candidate not in str(errors_list), f"Secret was exposed in errors(): {errors_list}"

