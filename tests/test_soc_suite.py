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
def soc_env(tmp_path, monkeypatch):
    db_file = tmp_path / "crowenox_soc.db"
    monkeypatch.setattr(auth, "DB_PATH", db_file)
    auth.reset_rate_limiter()
    auth.init_db(db_file)
    yield db_file
    auth.reset_rate_limiter()


def _login(username: str, password: str) -> TestClient:
    c = TestClient(web.app)
    r = c.post("/login", json={"username": username, "password": password}, follow_redirects=False)
    assert r.status_code == 303
    return c


def _register_and_login(username: str, password: str = "UserPass#123") -> TestClient:
    c = TestClient(web.app)
    assert c.post("/register", json={"username": username, "password": password}).status_code == 201
    return _login(username, password)


def test_new_routes_require_authentication_and_render_with_portal_links(soc_env):
    anon = TestClient(web.app)
    for page in ("/tools/threat-intel", "/cases", "/arena", "/ctf"):
        r = anon.get(page, follow_redirects=False)
        assert r.status_code == 303
        assert r.headers["location"] == "/login"

    assert anon.post("/api/threat-intel/lookup", json={"indicator": "8.8.8.8"}).status_code == 401
    assert anon.get("/api/cases").status_code == 401
    assert anon.get("/api/arena/challenges").status_code == 401

    admin = _login("CROWE", os.environ["ADMIN_PASSWORD"])
    portal_html = admin.get("/").text
    header_html = portal_html.split("</header>", 1)[0]
    assert 'href="/academy"' in header_html
    assert 'href="/cases"' not in header_html
    assert 'href="/arena"' not in header_html
    for route in ("/tools/threat-intel", "/cases", "/arena"):
        assert route in portal_html
        resp = admin.get(route)
        assert resp.status_code == 200
        assert 'rel="icon"' in resp.text and "/static/logo.png" in resp.text
    assert admin.get("/ctf").status_code == 200


def test_threat_intel_lookup_extract_blocklist_and_alert_correlation(soc_env):
    admin = _login("CROWE", os.environ["ADMIN_PASSWORD"])
    user = _register_and_login("analyst1")

    # Lookup IP, domain, URL, and known malware hash
    r_ip = user.post("/api/threat-intel/lookup", json={"indicator": "203.0.113.5"})
    assert r_ip.status_code == 200
    ip_body = r_ip.json()
    assert ip_body["type"] == "ip"
    assert "asn" in ip_body["details"] and "country" in ip_body["details"]
    assert ip_body["details"]["seen_in_alerts"] is False

    r_dom = user.post("/api/threat-intel/lookup", json={"indicator": "c2.example.invalid"})
    assert r_dom.status_code == 200
    assert r_dom.json()["type"] == "domain"
    assert "registrar" in r_dom.json()["details"]

    r_url = user.post("/api/threat-intel/lookup", json={"indicator": "http://c2.example.invalid/beacon"})
    assert r_url.status_code == 200
    assert r_url.json()["type"] == "url"

    r_hash = user.post("/api/threat-intel/lookup", json={"indicator": "44d88612fea8a8f36de82e1278abb02f"})
    assert r_hash.status_code == 200
    assert r_hash.json()["type"] == "hash"
    assert r_hash.json()["details"]["algorithm"] == "MD5"
    assert r_hash.json()["details"]["known_malware"] is True

    # IOC extraction from pasted text
    sample_text = (
        "Alert from 203.0.113.5 contacting http://c2.example.invalid/beacon "
        "with payload 44d88612fea8a8f36de82e1278abb02f on evil.example.com"
    )
    r_ext = user.post("/api/threat-intel/extract", json={"text": sample_text})
    assert r_ext.status_code == 200
    found_types = {x["type"] for x in r_ext.json()["iocs"]}
    assert {"ip", "url", "hash", "domain"}.issubset(found_types)

    # Trigger Log Analyzer alert so IP is correlated in Threat Intel
    log_lines = "\n".join(
        f"Dec 16 10:00:{i:02d} srv1 sshd[99]: Failed password for invalid user root from 203.0.113.5 port {41000 + i} ssh2"
        for i in range(10)
    ) + "\n"
    assert admin.post("/analyze", params={"year": 2026}, files={"file": ("auth.log", log_lines, "text/plain")}).status_code == 200

    r_corr = user.post("/api/threat-intel/lookup", json={"indicator": "203.0.113.5"}).json()
    assert r_corr["details"]["seen_in_alerts"] is True
    assert r_corr["details"]["alert_count"] >= 1

    # Regular user blocked from modifying blocklist (403)
    assert user.post("/api/threat-intel/blocklist", json={"indicator": "198.51.100.7", "reason": "test"}).status_code == 403

    # Admin can add and remove blocklist entries
    added = admin.post("/api/threat-intel/blocklist", json={"indicator": "198.51.100.7", "reason": "Known scanner"})
    assert added.status_code == 201
    entry_id = added.json()["id"]

    bl_lookup = user.post("/api/threat-intel/lookup", json={"indicator": "198.51.100.7"}).json()
    assert bl_lookup["in_blocklist"] is True
    assert bl_lookup["reputation_score"] >= 95

    assert user.delete(f"/api/threat-intel/blocklist/{entry_id}").status_code == 403
    assert admin.delete(f"/api/threat-intel/blocklist/{entry_id}").status_code == 200


def test_incident_response_cases_timeline_and_role_access(soc_env):
    admin = _login("CROWE", os.environ["ADMIN_PASSWORD"])
    alice = _register_and_login("alice_ir")
    bob = _register_and_login("bob_ir")

    # Alice creates a case
    r_create = alice.post(
        "/api/cases",
        json={"title": "SSH Brute Force Investigation", "severity": "high", "description": "Initial alert", "evidence": "203.0.113.5"},
    )
    assert r_create.status_code == 201
    case_id = r_create.json()["id"]
    assert r_create.json()["status"] == "open"
    assert len(r_create.json()["events"]) == 1

    # Alice appends a timeline event with file evidence
    r_ev = alice.post(
        f"/api/cases/{case_id}/events",
        data={"description": "Captured syslog snippet", "evidence": "Blocked on ufw"},
        files={"file": ("evidence.txt", b"Failed password from 203.0.113.5\n", "text/plain")},
    )
    assert r_ev.status_code == 201
    assert "evidence.txt" in r_ev.json()["evidence"]

    # Alice updates case status
    r_st = alice.patch(f"/api/cases/{case_id}/status", json={"status": "contained"})
    assert r_st.status_code == 200
    assert r_st.json()["status"] == "contained"

    # Bob cannot see or modify Alice's case
    assert bob.get("/api/cases").json()["cases"] == []
    assert bob.get(f"/api/cases/{case_id}").status_code == 403
    assert bob.patch(f"/api/cases/{case_id}/status", json={"status": "closed"}).status_code == 403
    assert bob.post(f"/api/cases/{case_id}/events", json={"description": "intrude"}).status_code == 403

    # Admin can view and close Alice's case
    admin_cases = admin.get("/api/cases").json()["cases"]
    assert any(c["id"] == case_id for c in admin_cases)
    assert admin.patch(f"/api/cases/{case_id}/status", json={"status": "closed"}).status_code == 200


def test_ctf_arena_flag_validation_scoring_duplicate_prevention_and_leaderboard(soc_env):
    alice = _register_and_login("ctf_alice")
    bob = _register_and_login("ctf_bob")

    ch_list = alice.get("/api/arena/challenges").json()
    assert ch_list["total_count"] == 10
    assert ch_list["score"] == 0
    categories = {c["category"] for c in ch_list["challenges"]}
    assert categories == {"logs", "web", "crypto", "forensics", "networking"}

    # Wrong flag rejected
    bad = alice.post("/api/arena/submit", json={"challenge_id": "LOG-01", "flag": "CROWENOX{wrong}"})
    assert bad.status_code == 200
    assert bad.json()["correct"] is False
    assert bad.json()["points_awarded"] == 0

    # Correct flag awards points
    ok1 = alice.post("/api/arena/submit", json={"challenge_id": "LOG-01", "flag": "CROWENOX{203.0.113.5}"})
    assert ok1.status_code == 200
    assert ok1.json()["correct"] is True
    assert ok1.json()["already_solved"] is False
    assert ok1.json()["points_awarded"] == 100

    # Duplicate solve prevented (0 additional points)
    dup = alice.post("/api/arena/submit", json={"challenge_id": "LOG-01", "flag": "CROWENOX{203.0.113.5}"})
    assert dup.status_code == 200
    assert dup.json()["already_solved"] is True
    assert dup.json()["points_awarded"] == 0

    # Alice solves a 200-pt challenge; Bob solves a 100-pt challenge
    assert alice.post("/api/arena/submit", json={"challenge_id": "CRY-02", "flag": "CROWENOX{TLSv1.3}"}).json()["points_awarded"] == 200
    assert bob.post("/api/arena/submit", json={"challenge_id": "WEB-01", "flag": "CROWENOX{nosniff}"}).json()["points_awarded"] == 100

    assert alice.get("/api/arena/challenges").json()["score"] == 300
    assert bob.get("/api/arena/challenges").json()["score"] == 100

    lb = alice.get("/api/arena/leaderboard").json()["leaderboard"]
    assert len(lb) == 2
    assert lb[0]["username"] == "ctf_alice" and lb[0]["score"] == 300 and lb[0]["solves"] == 2
    assert lb[1]["username"] == "ctf_bob" and lb[1]["score"] == 100 and lb[1]["solves"] == 1
