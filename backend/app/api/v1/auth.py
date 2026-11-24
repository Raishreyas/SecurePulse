"""Authentication router: login and current user profile (Phase 10C-3B.2)."""
import logging
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.auth_deps import get_current_admin
from app.core.config import settings
from app.core.rate_limiter import ReservationResult, login_rate_limiter
from app.core.security import create_access_token, verify_password, DUMMY_ARGON2ID_HASH
from app.db.database import get_db
from app.models.user import User
from app.schemas.auth import LoginRequest, TokenResponse, UserRead

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/auth", tags=["auth"])

GENERIC_LOGIN_ERROR_DETAIL = "Invalid username or password"


@router.post("/login", response_model=TokenResponse)
def login(
    payload: LoginRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> TokenResponse:
    """
    Authenticate an administrator with username and password.
    Returns an HS256 JWT access token upon successful authentication.
    
    Security guarantees:
    - Thread-safe IP-based rate limiting rejects repeated failures with 429 before Argon2 verification.
    - Same generic 401 response for non-existent users, incorrect passwords, and inactive accounts (prevents username enumeration).
    - Precomputed dummy Argon2id verification executed when username is not found to equalize timing.
    - Password verified before checking active status so inactive accounts cannot be enumerated.
    - User ID is stored in 'sub' claim.
    - No passwords or hashes are returned in response or logged.
    """
    client_ip = login_rate_limiter.get_client_ip(request)
    reservation = login_rate_limiter.acquire_reservation(client_ip)
    if reservation != ReservationResult.ALLOWED:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts. Please try again later.",
        )

    try:
        generic_auth_error = HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=GENERIC_LOGIN_ERROR_DETAIL,
            headers={"WWW-Authenticate": "Bearer"},
        )

        username_clean = payload.username.strip()
        if not username_clean:
            login_rate_limiter.record_failure(client_ip)
            verify_password(payload.password or "dummy", DUMMY_ARGON2ID_HASH)
            raise generic_auth_error

        user = db.query(User).filter(User.username == username_clean).first()
        if not user:
            # User not found — record failure and perform dummy Argon2id verification to equalize response timing
            login_rate_limiter.record_failure(client_ip)
            verify_password(payload.password, DUMMY_ARGON2ID_HASH)
            raise generic_auth_error

        # User exists: verify password against stored Argon2id hash
        if not verify_password(payload.password, user.hashed_password):
            # Invalid password — record failure and reject with same generic message
            login_rate_limiter.record_failure(client_ip)
            raise generic_auth_error

        # Password is correct: verify account active status
        if not user.is_active:
            # Inactive user with valid credentials — record failure and reject with same generic message
            login_rate_limiter.record_failure(client_ip)
            raise generic_auth_error

        # Successful login: reset rate limit tracking for this client IP
        login_rate_limiter.record_success(client_ip)

        # Issue access token using user.id as string subject
        access_token = create_access_token(subject=str(user.id))
        expires_in_seconds = settings.jwt_access_token_expire_minutes * 60

        return TokenResponse(
            access_token=access_token,
            token_type="bearer",
            expires_in=expires_in_seconds,
        )
    finally:
        login_rate_limiter.release_reservation(client_ip)


@router.get("/me", response_model=UserRead)
def get_current_user_profile(
    current_admin: User = Depends(get_current_admin),
) -> User:
    """
    Return the authenticated administrator's safe profile representation.
    Requires valid JWT authentication.
    Never returns password hashes.
    """
    return current_admin

