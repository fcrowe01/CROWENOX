import re

import pytest

pytest.importorskip("fastapi")
try:  # Starlette's TestClient uses httpx2 (newer) or httpx (older)
    import httpx2  # noqa: F401
except ImportError:
    pytest.importorskip("httpx")
pytest.importorskip("multipart")

from fastapi.testclient import TestClient  # noqa: E402

from loganalyzer import auth, web  # noqa: E402

auth.init_db()
client = TestClient(web.app)
client.post("/login", json={"username": auth.DEFAULT_ADMIN_USERNAME, "password": auth.DEFAULT_ADMIN_PASSWORD})
IP = "203.0.113.5"


def make_log(n: int, user: str = "admin") -> str:
    lines = ["Dec 16 09:59:58 srv1 CRON[1]: pam_unix(cron:session): session opened for user root"]
    for i in range(n):
        lines.append(f"Dec 16 10:00:{i:02d} srv1 sshd[99]: Failed password for invalid user {user} from {IP} port {40000 + i} ssh2")
    lines.append("Dec 16 10:01:30 srv1 sshd[99]: Accepted publickey for bob from 192.0.2.1 port 5 ssh2")
    return "\n".join(lines) + "\n"


def post(content, name="auth.log", **params):
    return client.post("/analyze", params={"year": 2026, **params}, files={"file": (name, content, "text/plain")})


def test_index_serves_dashboard():
    r = client.get("/")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/html")
    assert "LOGANALYZER" in r.text


def test_index_has_no_external_resources():
    html = client.get("/").text
    assert not re.search(r"""(?:src|href)\s*=\s*["']\s*(?:https?:)?//""", html)
    assert "@import" not in html and "url(http" not in html


def test_analyze_detects_bruteforce():
    r = post(make_log(12))
    assert r.status_code == 200
    body = r.json()
    assert body["metrics"] == {"parsed_events": 13, "alerts": 1, "unique_ips": 2, "high_severity": 1}
    alert = body["alerts"][0]
    assert (alert["rule_id"], alert["src_ip"], alert["count"], alert["severity"]) == ("ssh-bruteforce", IP, 10, "high")
    assert alert["users"] == ["admin"]
    assert len(alert["evidence"]) == 10 and all(IP in line for line in alert["evidence"])
    assert body["stats"]["total_lines"] == 14 and body["raw"]["lines"][0].startswith("Dec 16 09:59:58")


def test_analyze_below_threshold_returns_no_alerts():
    body = post(make_log(9)).json()
    assert body["alerts"] == [] and body["metrics"]["alerts"] == 0


def test_analyze_respects_custom_threshold():
    assert post(make_log(5), threshold=5).json()["metrics"]["alerts"] == 1


def test_hostile_log_content_is_returned_as_inert_json_data():
    r = post(make_log(10, user="<img/src=x/onerror=alert(1)>"))
    assert r.headers["content-type"].startswith("application/json")
    assert r.json()["alerts"][0]["users"] == ["<img/src=x/onerror=alert(1)>"]


def test_empty_file_is_rejected():
    assert post(b"  \n").status_code == 400


def test_binary_file_is_rejected():
    assert post(b"\x00\x01\x02binary").status_code == 415


def test_oversized_file_is_rejected(monkeypatch):
    monkeypatch.setattr(web, "MAX_UPLOAD_BYTES", 100)
    assert post("x" * 500).status_code == 413


@pytest.mark.parametrize("params", [{"threshold": 0}, {"window": 0}, {"cooldown": -1}, {"year": 1}])
def test_invalid_parameters_are_rejected(params):
    assert post(make_log(1), **params).status_code == 422


def test_missing_file_is_rejected():
    assert client.post("/analyze").status_code == 422
