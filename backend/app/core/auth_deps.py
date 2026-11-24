"""Authentication dependency for FastAPI endpoints (Phase 10C-3B.2)."""
import logging
from typing import Optional
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from app.core.security import decode_access_token, SecurityError
from app.db.database import get_db
from app.models.user import User

logger = logging.getLogger(__name__)

# Token URL pointing to login endpoint
oauth2_scheme = OAuth2PasswordBearer(
    tokenUrl="/api/v1/auth/login",
    auto_error=False,
)


def get_current_admin(
    token: Optional[str] = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
) -> User:
    """
    Dependency that authenticates an active administrator using an HS256 JWT bearer token.
    Enforces:
    - Token presence and valid bearer format
    - Valid signature and unexpired timestamp
    - Correct token type ('access')
    - Valid numeric user ID in 'sub' claim
    - User existence in the database
    - Active user status (is_active is True)
    - Returns HTTP 401 with WWW-Authenticate header on any authentication failure
    - Never exposes passwords, hashes, tokens, or internal error traces
    """
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials.",
        headers={"WWW-Authenticate": "Bearer"},
    )

    if not token:
        raise credentials_exception

    try:
        payload = decode_access_token(token)
    except SecurityError:
        raise credentials_exception
    except Exception as exc:
        logger.error("Unexpected error decoding token: %s", type(exc).__name__)
        raise credentials_exception

    user_id_str = payload.get("sub")
    if not user_id_str:
        raise credentials_exception

    try:
        user_id = int(user_id_str)
    except (ValueError, TypeError):
        raise credentials_exception

    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise credentials_exception

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is inactive.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return user

