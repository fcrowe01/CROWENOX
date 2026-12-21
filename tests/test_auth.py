import os
import re

import pytest

pytest.importorskip("fastapi")
try:
    import httpx2  # noqa: F401
except ImportError:
    pytest.importorskip("httpx")
pytest.importorskip("multipart")

from fastapi.testclient import TestClient  # noqa: E402

from loganalyzer import auth, web  # noqa: E402


@pytest.fixture()
def auth_client(tmp_path, monkeypatch):
    db_file = tmp_path / "crowenox.db"
    monkeypatch.setattr(auth, "DB_PATH", db_file)
    auth.reset_rate_limiter()
    auth.init_db(db_file)
    yield TestClient(web.app)
    auth.reset_rate_limiter()


@pytest.mark.parametrize("path", ["/login", "/register"])
def test_auth_pages_render_without_external_resources(auth_client, path):
    r = auth_client.get(path)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/html")
    assert not re.search(r"""(?:src|href)\s*=\s*["']\s*(?:https?:)?//""", r.text)
    assert "@import" not in r.text and "url(http" not in r.text


@pytest.mark.parametrize(
    "path",
    ["/", "/tools/log-analyzer", "/tools/port-scanner", "/tools/hash-checker", "/tools/password-strength"],
)
def test_protected_pages_redirect_without_session(auth_client, path):
    r = auth_client.get(path, follow_redirects=False)
    assert r.status_code in (302, 303, 307)
    assert r.headers["location"] == "/login"


def test_protected_apis_return_401_without_session(auth_client):
    assert auth_client.get("/me").status_code == 401
    assert auth_client.post("/api/port-scan", json={"host": "127.0.0.1", "ports": "80"}).status_code == 401
    assert auth_client.post("/api/hash", data={"algorithm": "sha256", "text": "hi"}).status_code == 401
    assert auth_client.post("/api/password-strength", json={"password": "test"}).status_code == 401
    assert auth_client.post("/analyze", files={"file": ("a.log", b"line\n", "text/plain")}).status_code == 401


def test_admin_crowe_login_and_me(auth_client):
    r = auth_client.post(
        "/login",
        json={"username": "CROWE", "password": os.environ["ADMIN_PASSWORD"]},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert r.headers["location"] == "/"
    set_cookie = r.headers.get("set-cookie", "").lower()
    assert auth.SESSION_COOKIE_NAME in set_cookie
    assert "httponly" in set_cookie
    assert "samesite=lax" in set_cookie

    me = auth_client.get("/me")
    assert me.status_code == 200
    assert me.json()["username"] == "CROWE"
    assert me.json()["role"] == "admin"


def test_production_cookie_sets_secure_flag(auth_client, monkeypatch):
    monkeypatch.setenv("ENV", "production")
    r = auth_client.post(
        "/login",
        json={"username": "CROWE", "password": os.environ["ADMIN_PASSWORD"]},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert "secure" in r.headers.get("set-cookie", "").lower()


def test_register_valid_lowercase_user_and_login_logout(auth_client):
    reg = auth_client.post(
        "/register",
        json={"username": "alice_01", "email": "alice@example.com", "password": "MyStrong#Password99"},
    )
    assert reg.status_code == 201
    body = reg.json()
    assert body["username"] == "alice_01"
    assert body["role"] == "user"

    login = auth_client.post(
        "/login",
        json={"username": "alice_01", "password": "MyStrong#Password99"},
        follow_redirects=False,
    )
    assert login.status_code == 303
    assert login.headers["location"] == "/"

    me = auth_client.get("/me")
    assert me.status_code == 200
    assert me.json()["username"] == "alice_01"
    assert me.json()["role"] == "user"

    out = auth_client.post("/logout")
    assert out.status_code == 200
    assert auth_client.get("/me").status_code == 401
    assert auth_client.get("/", follow_redirects=False).status_code == 303


@pytest.mark.parametrize("bad_user", ["Alice", "UPPER", "userName", "CROWE"])
def test_register_rejects_uppercase_username(auth_client, bad_user):
    r = auth_client.post("/register", json={"username": bad_user, "password": "Password123!"})
    assert r.status_code == 400
    assert r.json()["detail"] == "Username must be in lowercase"


def test_register_rejects_duplicate_username_and_email(auth_client):
    r1 = auth_client.post("/register", json={"username": "bob", "email": "bob@example.com", "password": "Password123!"})
    assert r1.status_code == 201

    r_dup_user = auth_client.post("/register", json={"username": "bob", "password": "OtherPassword123!"})
    assert r_dup_user.status_code == 409

    r_dup_email = auth_client.post("/register", json={"username": "bob2", "email": "bob@example.com", "password": "OtherPassword123!"})
    assert r_dup_email.status_code == 409


def test_login_rate_limiting_after_five_failures(auth_client):
    for _ in range(5):
        r = auth_client.post("/login", json={"username": "CROWE", "password": "wrong-password"})
        assert r.status_code == 401

    blocked = auth_client.post("/login", json={"username": "CROWE", "password": os.environ["ADMIN_PASSWORD"]})
    assert blocked.status_code == 429


def test_init_db_fails_when_admin_password_missing(tmp_path, monkeypatch):
    monkeypatch.delenv("ADMIN_PASSWORD", raising=False)
    monkeypatch.setattr(auth, "DEFAULT_ADMIN_PASSWORD", None)
    with pytest.raises(RuntimeError, match="ADMIN_PASSWORD"):
        auth.init_db(tmp_path / "no_admin_pw.db")
