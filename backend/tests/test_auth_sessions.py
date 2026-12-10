"""Phase 3 tests for authentication, Argon2id, server sessions, CSRF, fixation, and brute-force defense."""

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.main import create_app
from app.models.user import User, UserRole, UserSession
from app.security.sessions import hash_session_token


def _register_user(
    client: TestClient,
    email: str = "alice@example.com",
    full_name: str = "Alice Example",
    password: str = "Sup3rStrong!Pass99",
):
    return client.post(
        "/api/auth/register",
        json={"email": email, "full_name": full_name, "password": password},
    )


def test_register_and_login_argon2id_and_cookie_security_flags(
    client: TestClient, db_session: Session, test_settings: Settings
) -> None:
    res = _register_user(client)
    assert res.status_code == 201, res.text
    body = res.json()
    assert body["user"]["email"] == "alice@example.com"
    assert body["user"]["role"] == UserRole.USER.value
    assert "password_hash" not in body["user"]
    assert body["csrf_token"]

    set_cookie_headers = res.headers.get_list("set-cookie")
    session_cookie_header = next(
        h for h in set_cookie_headers if h.startswith(f"{test_settings.SESSION_COOKIE_NAME}=")
    )
    assert "HttpOnly" in session_cookie_header
    assert "SameSite=lax" in session_cookie_header.lower() or "samesite=lax" in session_cookie_header.lower()

    user = db_session.scalar(select(User).where(User.email == "alice@example.com"))
    assert user is not None
    assert user.password_hash.startswith("$argon2id$")

    raw_cookie = client.cookies.get(test_settings.SESSION_COOKIE_NAME)
    assert raw_cookie is not None
    stored_session = db_session.scalar(
        select(UserSession).where(UserSession.user_id == user.id)
    )
    assert stored_session is not None
    # Raw token must never be persisted; only SHA-256 digest is stored.
    assert stored_session.token_hash != raw_cookie
    assert stored_session.token_hash == hash_session_token(raw_cookie)

    me_res = client.get("/api/auth/me")
    assert me_res.status_code == 200
    assert me_res.json()["email"] == "alice@example.com"


def test_production_cookie_sets_secure_flag(db_session_factory, tmp_path) -> None:
    prod_settings = Settings(
        APP_ENV="production",
        DATABASE_URL=f"sqlite:///{tmp_path / 'prod_cookie_test.db'}",
        COOKIE_SECURE=True,
        COOKIE_SAMESITE="strict",
        PRIVATE_STORAGE_DIR=tmp_path / "storage",
        SECRET_KEY="prod-test-secret-key-at-least-32-chars-0123456789",
        AUDIT_CHECKPOINT_HMAC_KEY="prod-test-hmac-key-at-least-32-chars-0123456789",
    )
    app = create_app(prod_settings)
    from app.core.config import get_settings
    from app.core.database import get_db

    def _override_db():
        db = db_session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: prod_settings

    with TestClient(app) as prod_client:
        res = _register_user(prod_client, email="sec@example.com")
        assert res.status_code == 201
        set_cookies = res.headers.get_list("set-cookie")
        session_hdr = next(
            h for h in set_cookies if h.startswith(f"{prod_settings.SESSION_COOKIE_NAME}=")
        )
        assert "Secure" in session_hdr
        assert "HttpOnly" in session_hdr
        assert "samesite=strict" in session_hdr.lower()
        assert "strict-transport-security" in {k.lower() for k in res.headers.keys()}


def test_mass_assignment_role_escalation_blocked(client: TestClient) -> None:
    res = client.post(
        "/api/auth/register",
        json={
            "email": "attacker@example.com",
            "full_name": "Attacker",
            "password": "Sup3rStrong!Pass99",
            "role": "ADMIN",
        },
    )
    assert res.status_code == 422


def test_session_fixation_rotates_token_and_revokes_prior_session(
    app, test_settings: Settings
) -> None:
    with TestClient(app) as client_a, TestClient(app) as client_replay:
        reg = _register_user(client_a, email="bob@example.com")
        assert reg.status_code == 201
        first_cookie = client_a.cookies.get(test_settings.SESSION_COOKIE_NAME)
        assert first_cookie is not None

        # Login again while presenting the first session cookie (fixation scenario)
        login_res = client_a.post(
            "/api/auth/login",
            json={"email": "bob@example.com", "password": "Sup3rStrong!Pass99"},
        )
        assert login_res.status_code == 200
        second_cookie = client_a.cookies.get(test_settings.SESSION_COOKIE_NAME)
        assert second_cookie is not None
        assert second_cookie != first_cookie

        # Old session cookie must now be rejected
        client_replay.cookies.set(test_settings.SESSION_COOKIE_NAME, first_cookie)
        assert client_replay.get("/api/auth/me").status_code == 401

        # New session cookie must succeed
        assert client_a.get("/api/auth/me").status_code == 200


def test_logout_csrf_protection_and_session_invalidation(
    client: TestClient, test_settings: Settings
) -> None:
    reg = _register_user(client, email="carol@example.com")
    assert reg.status_code == 201
    csrf_token = reg.json()["csrf_token"]
    old_cookie = client.cookies.get(test_settings.SESSION_COOKIE_NAME)
    assert old_cookie is not None

    # Missing CSRF header -> 403
    no_csrf = client.post("/api/auth/logout")
    assert no_csrf.status_code == 403

    # Invalid CSRF header -> 403
    bad_csrf = client.post("/api/auth/logout", headers={"X-CSRF-Token": "wrong-token"})
    assert bad_csrf.status_code == 403

    # Valid CSRF header -> 200 and session revoked server-side
    ok_logout = client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf_token})
    assert ok_logout.status_code == 200

    # Replaying old cookie after logout must fail with 401
    client.cookies.set(test_settings.SESSION_COOKIE_NAME, old_cookie)
    assert client.get("/api/auth/me").status_code == 401


def test_unauthenticated_and_expired_session_rejected(
    client: TestClient, db_session: Session, test_settings: Settings
) -> None:
    assert client.get("/api/auth/me").status_code == 401

    client.cookies.set(test_settings.SESSION_COOKIE_NAME, "forged-session-token-value-123456")
    assert client.get("/api/auth/me").status_code == 401

    client.cookies.clear()
    reg = _register_user(client, email="dave@example.com")
    assert reg.status_code == 201
    raw_cookie = client.cookies.get(test_settings.SESSION_COOKIE_NAME)
    assert raw_cookie is not None

    # Expire session directly in DB
    db_sess = db_session.scalar(
        select(UserSession).where(
            UserSession.token_hash == hash_session_token(raw_cookie)
        )
    )
    assert db_sess is not None
    db_sess.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    db_session.commit()

    assert client.get("/api/auth/me").status_code == 401


def test_login_brute_force_lockout_and_generic_errors(
    client: TestClient, test_settings: Settings
) -> None:
    reg = _register_user(client, email="eve@example.com")
    assert reg.status_code == 201
    client.cookies.clear()

    # Unknown email and wrong password must yield identical generic error (no enumeration)
    unknown_res = client.post(
        "/api/auth/login",
        json={"email": "nobody@example.com", "password": "WrongPassword123!"},
    )
    assert unknown_res.status_code == 401

    for _ in range(test_settings.LOGIN_MAX_ATTEMPTS):
        wrong_res = client.post(
            "/api/auth/login",
            json={"email": "eve@example.com", "password": "WrongPassword123!"},
        )
        assert wrong_res.status_code == 401
        assert wrong_res.json()["detail"] == unknown_res.json()["detail"]

    # Subsequent login attempt (even with valid password) must be locked out with 429
    locked_res = client.post(
        "/api/auth/login",
        json={"email": "eve@example.com", "password": "Sup3rStrong!Pass99"},
    )
    assert locked_res.status_code == 429
    assert "Retry-After" in locked_res.headers


def test_sql_injection_payload_in_login_and_security_headers(
    client: TestClient,
) -> None:
    res = client.post(
        "/api/auth/login",
        json={"email": "admin@example.com' OR 1=1 --", "password": "anything"},
    )
    assert res.status_code == 422

    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.headers.get("X-Content-Type-Options") == "nosniff"
    assert health.headers.get("X-Frame-Options") == "DENY"
    assert health.headers.get("Cache-Control") == "no-store"
