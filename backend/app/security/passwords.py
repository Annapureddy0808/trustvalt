"""Argon2id password hashing and constant-time-safe verification."""

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

_PASSWORD_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)

# Precomputed dummy Argon2id hash used when email does not exist to mitigate timing enumeration.
_DUMMY_ARGON2_HASH = _PASSWORD_HASHER.hash("trustvault-dummy-constant-time-padding-secret")


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _PASSWORD_HASHER.hash(plain_password)


def verify_password(password_hash: str, plain_password: str) -> bool:
    """Verify a plaintext password against a stored Argon2id hash."""
    try:
        return _PASSWORD_HASHER.verify(password_hash, plain_password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def verify_dummy_password(plain_password: str) -> None:
    """Run Argon2id verification on a dummy hash to equalize response timing."""
    verify_password(_DUMMY_ARGON2_HASH, plain_password)


def needs_rehash(password_hash: str) -> bool:
    """Return True if stored hash parameters are weaker than current policy."""
    return _PASSWORD_HASHER.check_needs_rehash(password_hash)
