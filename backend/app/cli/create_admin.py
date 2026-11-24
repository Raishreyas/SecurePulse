"""One-time administrator provisioning CLI for SecurePulse (Phase 10C-3B.2)."""
import getpass
import sys
from sqlalchemy.exc import IntegrityError

from app.core.security import hash_password
from app.db.database import SessionLocal
from app.models.user import User

MIN_ADMIN_PASSWORD_LENGTH = 12
MAX_ADMIN_USERNAME_LENGTH = 64


def create_admin_interactive(
    input_func=input,
    getpass_func=getpass.getpass,
    session_factory=SessionLocal,
    out_func=print,
) -> int:
    """
    Interactively provision an administrator account.
    Returns 0 on success, 1 on validation or database error.
    Never prints or logs passwords or hashes.
    """
    try:
        username = input_func("Admin username: ").strip()
    except (KeyboardInterrupt, EOFError):
        out_func("\nOperation canceled.")
        return 1

    if not username:
        out_func("Error: Username cannot be empty.")
        return 1

    if len(username) > MAX_ADMIN_USERNAME_LENGTH:
        out_func(f"Error: Username cannot exceed {MAX_ADMIN_USERNAME_LENGTH} characters.")
        return 1

    try:
        password = getpass_func("Admin password (min 12 chars): ")
        confirm_password = getpass_func("Confirm password: ")
    except (KeyboardInterrupt, EOFError):
        out_func("\nOperation canceled.")
        return 1

    if len(password) < MIN_ADMIN_PASSWORD_LENGTH:
        out_func(f"Error: Password must be at least {MIN_ADMIN_PASSWORD_LENGTH} characters long.")
        return 1

    if password != confirm_password:
        out_func("Error: Passwords do not match.")
        return 1

    session = session_factory()
    try:
        # Check if username already exists
        existing = session.query(User).filter(User.username == username).first()
        if existing:
            out_func(f"Error: Administrator with username '{username}' already exists.")
            return 1

        # Hash with Argon2id and persist
        hashed = hash_password(password)
        new_admin = User(
            username=username,
            hashed_password=hashed,
            is_active=True,
        )
        session.add(new_admin)
        session.commit()
        out_func(f"Success: Administrator '{username}' created successfully.")
        return 0
    except IntegrityError:
        session.rollback()
        out_func(f"Error: Administrator with username '{username}' already exists.")
        return 1
    except Exception as exc:
        session.rollback()
        out_func(f"Error: Failed to create administrator ({type(exc).__name__}).")
        return 1
    finally:
        session.close()


def main():
    """CLI entry point for python -m app.cli.create_admin."""
    code = create_admin_interactive()
    sys.exit(code)


if __name__ == "__main__":
    main()

