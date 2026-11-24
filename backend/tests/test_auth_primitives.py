"""Tests for authentication primitives, password hashing, and JWT tokens (Phase 10C-3B.1)."""
import time
from datetime import timedelta
import pytest
from pydantic import ValidationError

from app.core.config import Settings
from app.core.security import (
    hash_password,
    verify_password,
    create_access_token,
    decode_access_token,
    InvalidTokenError,
    ExpiredTokenError,
)
from app.schemas.auth import LoginRequest, TokenResponse, UserRead


# ── Password Hashing & Verification Tests ────────────────────────────────────

def test_argon2_hashing_and_verification():
    """Verify Argon2id successfully hashes plaintext and verifies accurately."""
    password = "SuperSecretPassword123!"
    hashed = hash_password(password)

    # Argon2id produces a formatted string with $argon2id$ algorithm identifier
    assert hashed.startswith("$argon2id$")
    assert hashed != password

    # Correct password verifies
    assert verify_password(password, hashed) is True


def test_wrong_password_rejected():
    """Verify wrong passwords fail verification cleanly without raising exceptions."""
    hashed = hash_password("CorrectHorseBatteryStaple")
    assert verify_password("WrongPassword", hashed) is False
    assert verify_password("", hashed) is False
    assert verify_password("CorrectHorseBatteryStaple", "") is False


def test_empty_password_hash_raises():
    """Verify empty plaintext password cannot be hashed."""
    with pytest.raises(ValueError, match="Password cannot be empty"):
        hash_password("")


def test_invalid_hash_string_rejected():
    """Verify malformed hash strings return False safely."""
    assert verify_password("any_password", "not_an_argon_hash") is False
    assert verify_password("any_password", "$argon2id$invalid_structure") is False


def test_dummy_argon2id_hash_compatibility_and_verification():
    """Verify DUMMY_ARGON2ID_HASH is a valid Argon2id hash and verifies safely without errors."""
    from app.core.security import DUMMY_ARGON2ID_HASH

    assert DUMMY_ARGON2ID_HASH.startswith("$argon2id$v=19$m=65536,t=3,p=4$")
    # Verifying against any password executes successfully (full KDF) and safely returns False
    assert verify_password("DummyCheck123!", DUMMY_ARGON2ID_HASH) is False
    assert verify_password("AnotherPassword", DUMMY_ARGON2ID_HASH) is False


# ── JWT Token Creation & Decoding Tests ──────────────────────────────────────

def test_create_and_decode_access_token():
    """Verify JWT access token roundtrips successfully with expected claims."""
    token = create_access_token(subject="admin", expires_delta=timedelta(minutes=15))
    assert isinstance(token, str)
    assert len(token.split(".")) == 3

    payload = decode_access_token(token)
    assert payload["sub"] == "admin"
    assert payload["type"] == "access"
    assert "exp" in payload
    assert "iat" in payload


def test_expired_token_rejected():
    """Verify expired token raises ExpiredTokenError."""
    # Token expired 1 minute ago
    token = create_access_token(subject="admin", expires_delta=timedelta(minutes=-1))
    with pytest.raises(ExpiredTokenError, match="Token has expired"):
        decode_access_token(token)


def test_invalid_signature_rejected():
    """Verify tokens signed with a different key are rejected with InvalidTokenError."""
    import jwt
    foreign_token = jwt.encode(
        {"sub": "admin", "exp": int(time.time()) + 3600, "type": "access"},
        "wrong-signing-secret-key-32-chars-long!",
        algorithm="HS256",
    )
    with pytest.raises(InvalidTokenError):
        decode_access_token(foreign_token)


def test_reserved_claim_overrides_rejected():
    """Verify attempts to override reserved claims (sub, exp, iat, type) raise ValueError."""
    for reserved_claim in ["sub", "exp", "iat", "type"]:
        with pytest.raises(ValueError, match="Cannot override reserved JWT claim"):
            create_access_token(
                subject="admin",
                custom_claims={reserved_claim: "override_val"},
            )


def test_empty_or_malformed_token_rejected():
    """Verify empty or non-JWT strings raise InvalidTokenError."""
    with pytest.raises(InvalidTokenError):
        decode_access_token("")
    with pytest.raises(InvalidTokenError):
        decode_access_token("this.is.not.a.valid.jwt")


# ── Configuration Security Tests ─────────────────────────────────────────────

def test_missing_jwt_key_rejected_in_development_and_testing(monkeypatch):
    """Verify missing JWT_SECRET_KEY is rejected in all environments, including development and testing."""
    monkeypatch.delenv("JWT_SECRET_KEY", raising=False)
    monkeypatch.delenv("jwt_secret_key", raising=False)
    for env in ["development", "testing", "test"]:
        with pytest.raises(ValidationError) as exc:
            Settings(_env_file=None, app_env=env)
        # Missing required field error
        assert "Field required" in str(exc.value) or "jwt_secret_key" in str(exc.value)


def test_explicit_development_and_test_keys_accepted(monkeypatch):
    """Verify explicit development and test keys are accepted without raising errors."""
    monkeypatch.delenv("JWT_SECRET_KEY", raising=False)
    monkeypatch.delenv("jwt_secret_key", raising=False)
    for env in ["development", "testing", "test"]:
        cfg = Settings(_env_file=None, app_env=env, jwt_secret_key="dev-test-explicit-key-12345")
        assert cfg.jwt_secret_key.get_secret_value() == "dev-test-explicit-key-12345"


def test_no_fallback_to_secret_key(monkeypatch):
    """Verify jwt_secret_key does not silently fall back to secret_key when omitted."""
    monkeypatch.delenv("JWT_SECRET_KEY", raising=False)
    monkeypatch.delenv("jwt_secret_key", raising=False)
    # Providing secret_key while omitting jwt_secret_key must fail
    with pytest.raises(ValidationError) as exc:
        Settings(_env_file=None, app_env="development", secret_key="my-general-secret-key-32-chars!")
    assert "jwt_secret_key" in str(exc.value)


def test_jwt_config_strict_environments_enforce_strong_secret(monkeypatch):
    """Verify production/staging reject missing, short, or placeholder JWT_SECRET_KEY."""
    monkeypatch.delenv("JWT_SECRET_KEY", raising=False)
    monkeypatch.delenv("jwt_secret_key", raising=False)
    for env in ["production", "prod", "staging"]:
        # Missing
        with pytest.raises(ValidationError) as exc1:
            Settings(_env_file=None, app_env=env, secret_key="x" * 32)
        assert "Field required" in str(exc1.value) or "jwt_secret_key" in str(exc1.value)

        # Empty/whitespace
        with pytest.raises(ValidationError) as exc_empty:
            Settings(_env_file=None, app_env=env, secret_key="x" * 32, jwt_secret_key="   ")
        assert "JWT_SECRET_KEY cannot be empty or whitespace-only" in str(exc_empty.value)

        # Short
        with pytest.raises(ValidationError) as exc2:
            Settings(_env_file=None, app_env=env, secret_key="x" * 32, jwt_secret_key="short")
        assert "JWT_SECRET_KEY must be at least 32 characters long" in str(exc2.value)

        # Placeholder
        with pytest.raises(ValidationError) as exc3:
            Settings(_env_file=None, app_env=env, secret_key="x" * 32, jwt_secret_key="change-me-to-a-random-secret")
        assert "JWT_SECRET_KEY cannot use an insecure default or placeholder" in str(exc3.value)


def test_jwt_config_never_leaks_secret(caplog, monkeypatch):
    """Verify validation errors and error inputs never expose the rejected JWT secret."""
    monkeypatch.delenv("JWT_SECRET_KEY", raising=False)
    monkeypatch.delenv("jwt_secret_key", raising=False)
    sensitive_jwt_secret = "sensitive-jwt-signing-key-123"
    with pytest.raises(ValidationError) as exc_info:
        Settings(_env_file=None, app_env="production", secret_key="x" * 32, jwt_secret_key=sensitive_jwt_secret)
    err_str = str(exc_info.value)
    err_repr = repr(exc_info.value)
    errors_list = exc_info.value.errors()

    assert sensitive_jwt_secret not in err_str
    assert sensitive_jwt_secret not in err_repr
    assert sensitive_jwt_secret not in str(errors_list)


def test_jwt_unsupported_algorithm_rejected():
    """Verify only HS256 is accepted for jwt_algorithm."""
    with pytest.raises(ValidationError) as exc_info:
        Settings(_env_file=None, jwt_algorithm="none")
    assert "Unsupported JWT algorithm" in str(exc_info.value)

    with pytest.raises(ValidationError) as exc_info2:
        Settings(_env_file=None, jwt_algorithm="RS256")
    assert "Unsupported JWT algorithm" in str(exc_info2.value)


# ── Schema Hygiene Tests ─────────────────────────────────────────────────────

def test_auth_schemas_do_not_leak_hashes():
    """Verify UserRead schema does not contain password or hash fields."""
    user_fields = UserRead.model_fields.keys()
    assert "hashed_password" not in user_fields
    assert "password" not in user_fields
    assert "password_hash" not in user_fields

