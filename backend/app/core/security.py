"""Password hashing and JWT token management for SecurePulse (Phase 10C-3B.1)."""
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional
import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError

from app.core.config import settings

logger = logging.getLogger(__name__)

# Initialize Argon2id password hasher with secure defaults
# Argon2id provides state-of-the-art resistance against GPU/ASIC cracking
_hasher = PasswordHasher()

# Precomputed, static Argon2id hash compatible with _hasher default parameters
# (argon2id, v=19, m=65536, t=3, p=4, salt_len=16, hash_len=32).
# Used during login failure for unknown usernames to equalize verification timing
# without generating hashes at runtime or storing a real password representation.
DUMMY_ARGON2ID_HASH = (
    "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQxNjAxMjM0NQ$qU3nQe7wK1mZ9yX4vB8cD2fH6jL0pN5rT3vX1zC7bEA"
)


class SecurityError(Exception):
    """Base exception for authentication and token validation errors."""
    pass


class InvalidTokenError(SecurityError):
    """Raised when a JWT token is invalid, malformed, or has an incorrect signature/type."""
    pass


class ExpiredTokenError(SecurityError):
    """Raised when a JWT token has expired."""
    pass


def hash_password(plain_password: str) -> str:
    """
    Hash a plaintext password using Argon2id.
    Never logs or exposes the plaintext password.
    """
    if not plain_password:
        raise ValueError("Password cannot be empty.")
    return _hasher.hash(plain_password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """
    Verify a plaintext password against an Argon2id hash.
    Returns True if valid, False otherwise.
    Never logs passwords or comparison details.
    """
    if not plain_password or not hashed_password:
        return False
    try:
        return _hasher.verify(hashed_password, plain_password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False
    except Exception as exc:
        logger.error("Unexpected error during password verification: %s", type(exc).__name__)
        return False


RESERVED_JWT_CLAIMS = {"sub", "exp", "iat", "type"}


def create_access_token(
    subject: str,
    expires_delta: Optional[timedelta] = None,
    custom_claims: Optional[Dict[str, Any]] = None,
) -> str:
    """
    Create a signed HS256 JWT access token.
    - Explicit expiration claim (exp)
    - Issued at claim (iat)
    - Subject claim (sub)
    - Token type claim (type: 'access')
    - Rejects any attempt in custom_claims to override reserved claims
    """
    if not subject:
        raise ValueError("JWT subject ('sub') cannot be empty.")

    if custom_claims:
        conflicting = RESERVED_JWT_CLAIMS.intersection(custom_claims.keys())
        if conflicting:
            raise ValueError(
                f"Cannot override reserved JWT claim(s): {', '.join(sorted(conflicting))}."
            )

    now = datetime.now(timezone.utc)
    if expires_delta:
        expire = now + expires_delta
    else:
        expire = now + timedelta(minutes=settings.jwt_access_token_expire_minutes)

    payload: Dict[str, Any] = {
        "sub": str(subject),
        "iat": now,
        "exp": expire,
        "type": "access",
    }
    if custom_claims:
        payload.update(custom_claims)

    signing_key = settings.jwt_secret_key.get_secret_value()
    encoded_jwt = jwt.encode(
        payload,
        signing_key,
        algorithm=settings.jwt_algorithm,
    )
    return encoded_jwt


def decode_access_token(token: str, verify_exp: bool = True) -> Dict[str, Any]:
    """
    Decode and validate a signed JWT access token.
    Enforces:
    - Signature verification using jwt_secret_key
    - Explicit algorithm whitelist (only settings.jwt_algorithm)
    - Expiration check (exp)
    - Subject presence (sub)
    - Token type check (must be 'access')
    """
    if not token or not isinstance(token, str):
        raise InvalidTokenError("Token string must be provided.")

    signing_key = settings.jwt_secret_key.get_secret_value()
    try:
        payload = jwt.decode(
            token,
            signing_key,
            algorithms=[settings.jwt_algorithm],
            options={"verify_exp": verify_exp, "require": ["exp", "sub", "type"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise ExpiredTokenError("Token has expired.") from exc
    except jwt.PyJWTError as exc:
        raise InvalidTokenError(f"Invalid token: {type(exc).__name__}") from exc

    if payload.get("type") != "access":
        raise InvalidTokenError(f"Invalid token type: expected 'access', got '{payload.get('type')}'.")

    return payload

