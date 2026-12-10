"""PostgreSQL-backed sliding-window login brute-force rate limiter."""

from datetime import datetime, timedelta, timezone

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models.user import LoginAttempt


def ensure_utc(dt: datetime) -> datetime:
    """Normalize naive or offset datetimes to timezone-aware UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def normalize_email(email: str) -> str:
    """Normalize email addresses consistently for lookups and rate limiting."""
    return email.strip().lower()


def _compute_lockout_retry_after(
    attempts: list[LoginAttempt],
    now: datetime,
    max_attempts: int,
    window_seconds: int,
    lockout_seconds: int,
) -> int | None:
    consecutive_failures: list[datetime] = []
    for attempt in attempts:
        if attempt.succeeded:
            break
        consecutive_failures.append(ensure_utc(attempt.attempted_at))

    if len(consecutive_failures) < max_attempts:
        return None

    latest_failure = consecutive_failures[0]
    nth_failure = consecutive_failures[max_attempts - 1]
    if (latest_failure - nth_failure) <= timedelta(seconds=window_seconds):
        lockout_until = latest_failure + timedelta(seconds=lockout_seconds)
        if now < lockout_until:
            remaining = int((lockout_until - now).total_seconds())
            return max(1, remaining)
    return None


def check_login_rate_limit(
    db: Session,
    email: str,
    ip_address: str,
    settings: Settings,
) -> int | None:
    """
    Return retry-after seconds if email or IP is locked out, else None.
    """
    now = datetime.now(timezone.utc)
    lookback = max(settings.LOGIN_WINDOW_SECONDS, settings.LOGIN_LOCKOUT_SECONDS)
    cutoff = now - timedelta(seconds=lookback)
    normalized = normalize_email(email)

    email_attempts = list(
        db.scalars(
            select(LoginAttempt)
            .where(
                LoginAttempt.email_normalized == normalized,
                LoginAttempt.attempted_at >= cutoff,
            )
            .order_by(desc(LoginAttempt.attempted_at))
            .limit(settings.LOGIN_MAX_ATTEMPTS + 5)
        )
    )
    email_retry = _compute_lockout_retry_after(
        email_attempts,
        now,
        settings.LOGIN_MAX_ATTEMPTS,
        settings.LOGIN_WINDOW_SECONDS,
        settings.LOGIN_LOCKOUT_SECONDS,
    )

    ip_attempts = list(
        db.scalars(
            select(LoginAttempt)
            .where(
                LoginAttempt.ip_address == ip_address,
                LoginAttempt.attempted_at >= cutoff,
            )
            .order_by(desc(LoginAttempt.attempted_at))
            .limit(settings.LOGIN_MAX_ATTEMPTS * 2 + 5)
        )
    )
    # Use a slightly higher per-IP ceiling (2x per-email) to tolerate shared NATs while still blocking sprays.
    ip_retry = _compute_lockout_retry_after(
        ip_attempts,
        now,
        settings.LOGIN_MAX_ATTEMPTS * 2,
        settings.LOGIN_WINDOW_SECONDS,
        settings.LOGIN_LOCKOUT_SECONDS,
    )

    if email_retry and ip_retry:
        return max(email_retry, ip_retry)
    return email_retry or ip_retry


def record_login_attempt(
    db: Session,
    email: str,
    ip_address: str,
    succeeded: bool,
) -> None:
    """Persist a login attempt outcome for rate-limit tracking."""
    attempt = LoginAttempt(
        email_normalized=normalize_email(email),
        ip_address=ip_address,
        succeeded=succeeded,
        attempted_at=datetime.now(timezone.utc),
    )
    db.add(attempt)
