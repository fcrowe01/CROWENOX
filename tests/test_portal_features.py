import os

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
def isolated_db(tmp_path, monkeypatch):
    db_file = tmp_path / "crowenox_features.db"
    monkeypatch.setattr(auth, "DB_PATH", db_file)
    auth.reset_rate_limiter()
    auth.init_db(db_file)
    yield db_file
    auth.reset_rate_limiter()


def _login_client(username: str, password: str) -> TestClient:
    c = TestClient(web.app)
    r = c.post("/login", json={"username": username, "password": password}, follow_redirects=False)
    assert r.status_code == 303
    return c


def test_admin_panel_access_control_and_user_management(isolated_db):
    admin = _login_client("CROWE", os.environ["ADMIN_PASSWORD"])

    assert admin.get("/admin").status_code == 200
    reg = admin.post("/register", json={"username": "analyst", "password": "Password123!"})
    assert reg.status_code == 201
    user_id = reg.json()["id"]

    # Regular user cannot access /admin or /api/admin/*
    regular = _login_client("analyst", "Password123!")
    assert regular.get("/admin", follow_redirects=False).status_code == 403
    assert regular.get("/api/admin/users").status_code == 403
    assert regular.delete(f"/api/admin/users/{user_id}").status_code == 403
    assert regular.patch(f"/api/admin/users/{user_id}/role").status_code == 403

    # Admin lists users, toggles role, cannot delete self, can delete other user
    users = admin.get("/api/admin/users").json()["users"]
    assert len(users) == 2
    admin_id = next(u["id"] for u in users if u["username"] == "CROWE")

    assert admin.delete(f"/api/admin/users/{admin_id}").status_code == 400
    assert admin.patch(f"/api/admin/users/{admin_id}/role").status_code == 400

    toggled = admin.patch(f"/api/admin/users/{user_id}/role")
    assert toggled.status_code == 200
    assert toggled.json()["role"] == "admin"

    toggled_back = admin.patch(f"/api/admin/users/{user_id}/role")
    assert toggled_back.status_code == 200
    assert toggled_back.json()["role"] == "user"

    deleted = admin.delete(f"/api/admin/users/{user_id}")
    assert deleted.status_code == 200
    assert len(admin.get("/api/admin/users").json()["users"]) == 1


def test_profile_and_password_change(isolated_db):
    c = TestClient(web.app)
    assert c.post("/register", json={"username": "operator", "password": "OldPassword!1"}).status_code == 201
    user_client = _login_client("operator", "OldPassword!1")

    assert user_client.get("/profile").status_code == 200
    me = user_client.get("/me").json()
    assert me["username"] == "operator"
    assert me["role"] == "user"
    assert "created_at" in me and me["created_at"]

    # Wrong current password rejected
    bad = user_client.post("/api/profile/password", json={"current_password": "wrong", "new_password": "NewPassword!2"})
    assert bad.status_code == 400

    # Valid password change succeeds
    ok = user_client.post(
        "/api/profile/password",
        json={"current_password": "OldPassword!1", "new_password": "NewPassword!2"},
    )
    assert ok.status_code == 200

    # New password works for login, old password fails
    fresh = TestClient(web.app)
    assert fresh.post("/login", json={"username": "operator", "password": "OldPassword!1"}).status_code == 401
    assert fresh.post("/login", json={"username": "operator", "password": "NewPassword!2"}, follow_redirects=False).status_code == 303


def test_command_academy_loads_and_shows_levels(isolated_db):
    anon = TestClient(web.app)
    assert anon.get("/tools/academy", follow_redirects=False).status_code == 303

    admin = _login_client("CROWE", os.environ["ADMIN_PASSWORD"])
    r = admin.get("/tools/academy")
    assert r.status_code == 200
    html = r.text
    for level in ("Beginner", "Intermediate", "Advanced"):
        assert level in html
    for cmd in ("nmap", "grep", "netstat", "chmod", "ssh", "tcpdump"):
        assert cmd in html


def test_custom_404_and_favicons_and_export_buttons(isolated_db):
    admin = _login_client("CROWE", os.environ["ADMIN_PASSWORD"])

    not_found = admin.get("/this-route-does-not-exist", headers={"accept": "text/html"})
    assert not_found.status_code == 404
    assert not_found.headers["content-type"].startswith("text/html")
    assert "CROWENOX" in not_found.text
    assert "/static/logo.png" in not_found.text

    for page in ("/", "/admin", "/profile", "/tools/log-analyzer", "/tools/port-scanner", "/tools/hash-checker", "/tools/password-strength", "/tools/academy"):
        resp = admin.get(page)
        assert resp.status_code == 200
        assert 'rel="icon"' in resp.text and "/static/logo.png" in resp.text

    for export_page in ("/tools/log-analyzer", "/tools/hash-checker", "/tools/password-strength"):
        html = admin.get(export_page).text
        assert "Export JSON" in html
        assert "Save PDF" in html


def test_dedicated_academy_course_page_and_portal_nav(isolated_db):
    anon = TestClient(web.app)
    r_anon = anon.get("/academy", follow_redirects=False)
    assert r_anon.status_code == 303
    assert r_anon.headers["location"] == "/login"

    admin = _login_client("CROWE", os.environ["ADMIN_PASSWORD"])

    # Portal header has ACADEMY link to /academy and Command Academy is no longer a tool card
    portal_html = admin.get("/").text
    assert 'href="/academy"' in portal_html
    assert "ACADEMY" in portal_html
    assert "MODULE // ACADEMY" not in portal_html

    # Dedicated /academy course page loads with 3 levels, 24 modules, search, filter, and progress
    r = admin.get("/academy")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/html")
    html = r.text
    for level in ("Level 1 — Beginner", "Level 2 — Intermediate", "Level 3 — Advanced"):
        assert level in html
    for mod_id in ("B-01", "B-08", "I-01", "I-08", "A-01", "A-08"):
        assert mod_id in html
    for ui_marker in ('id="search"', 'id="syllabus"', 'id="overall-bar"', 'data-level="Beginner"', 'data-level="Intermediate"', 'data-level="Advanced"'):
        assert ui_marker in html
    assert "Cybersecurity Use" in html
    assert "Ethical Warning" in html
    assert 'rel="icon"' in html and "/static/logo.png" in html


def test_admin_panel_role_hardening(isolated_db):
    # (3) Unauthenticated user is redirected to /login for /admin and gets 401 on admin APIs
    anon = TestClient(web.app)
    r_anon = anon.get("/admin", follow_redirects=False)
    assert r_anon.status_code == 303
    assert r_anon.headers["location"] == "/login"
    assert anon.get("/api/admin/users").status_code == 401
    assert anon.delete("/api/admin/users/1").status_code == 401
    assert anon.patch("/api/admin/users/1/role").status_code == 401

    # (1) Admin user gets 200
    admin = _login_client("CROWE", os.environ["ADMIN_PASSWORD"])
    assert admin.get("/admin").status_code == 200
    assert admin.get("/api/admin/users").status_code == 200

    # (2) Regular user gets 403 on /admin and all admin action endpoints
    reg = anon.post("/register", json={"username": "regularuser", "password": "Password123!"})
    assert reg.status_code == 201
    uid = reg.json()["id"]
    regular = _login_client("regularuser", "Password123!")
    assert regular.get("/admin", follow_redirects=False).status_code == 403
    assert regular.get("/api/admin/users").status_code == 403
    assert regular.delete(f"/api/admin/users/{uid}").status_code == 403
    assert regular.patch(f"/api/admin/users/{uid}/role").status_code == 403
