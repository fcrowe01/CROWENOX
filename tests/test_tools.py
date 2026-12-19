import hashlib
import re
import socket

import pytest

pytest.importorskip("fastapi")
try:
    import httpx2  # noqa: F401
except ImportError:
    pytest.importorskip("httpx")
pytest.importorskip("multipart")

from fastapi.testclient import TestClient  # noqa: E402

from loganalyzer import auth, web  # noqa: E402

auth.init_db()
client = TestClient(web.app)
client.post("/login", json={"username": auth.DEFAULT_ADMIN_USERNAME, "password": auth.DEFAULT_ADMIN_PASSWORD})


@pytest.mark.parametrize("path", ["/tools/port-scanner", "/tools/hash-checker", "/tools/password-strength"])
def test_tool_pages_serve_html_without_external_resources(path):
    r = client.get(path)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/html")
    assert not re.search(r"""(?:src|href)\s*=\s*["']\s*(?:https?:)?//""", r.text)
    assert "@import" not in r.text and "url(http" not in r.text


def test_portal_lists_all_tools_as_active():
    html = client.get("/").text
    assert "COMING SOON" not in html
    for route in ("/tools/log-analyzer", "/tools/port-scanner", "/tools/hash-checker", "/tools/password-strength"):
        assert route in html


def test_port_scanner_detects_open_local_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        r = client.post("/api/port-scan", json={"host": "127.0.0.1", "ports": str(port), "timeout_ms": 200})
        assert r.status_code == 200
        body = r.json()
        assert body["host"] == "127.0.0.1"
        assert body["scanned_count"] == 1
        assert body["open_count"] == 1
        assert body["open_ports"][0]["port"] == port
        assert body["open_ports"][0]["state"] == "open"


@pytest.mark.parametrize("host", ["8.8.8.8", "example.com", "192.168.1.1"])
def test_port_scanner_blocks_non_allowlisted_hosts(host):
    r = client.post("/api/port-scan", json={"host": host, "ports": "80"})
    assert r.status_code == 403


@pytest.mark.parametrize("ports", ["abc", "0", "70000", "100-50", "1-2000"])
def test_port_scanner_rejects_invalid_ports(ports):
    r = client.post("/api/port-scan", json={"host": "127.0.0.1", "ports": ports})
    assert r.status_code == 400


@pytest.mark.parametrize(
    ("algo", "fn"),
    [("md5", hashlib.md5), ("sha1", hashlib.sha1), ("sha256", hashlib.sha256), ("sha512", hashlib.sha512)],
)
def test_hash_checker_text_algorithms_and_comparison(algo, fn):
    payload = "crowenox-offline-check"
    expected = fn(payload.encode("utf-8")).hexdigest()

    r_match = client.post("/api/hash", data={"algorithm": algo, "text": payload, "expected_hash": expected.upper()})
    assert r_match.status_code == 200
    body = r_match.json()
    assert body["digest"] == expected
    assert body["matched"] is True

    r_mismatch = client.post("/api/hash", data={"algorithm": algo, "text": payload, "expected_hash": "0" * len(expected)})
    assert r_mismatch.status_code == 200
    assert r_mismatch.json()["matched"] is False


def test_hash_checker_file_upload():
    content = b"crowenox-binary-integrity-test"
    expected = hashlib.sha256(content).hexdigest()
    r = client.post(
        "/api/hash",
        data={"algorithm": "sha256", "expected_hash": expected},
        files={"file": ("sample.bin", content, "application/octet-stream")},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["source"] == "sample.bin"
    assert body["bytes"] == len(content)
    assert body["digest"] == expected
    assert body["matched"] is True


def test_hash_checker_rejects_unsupported_algorithm():
    r = client.post("/api/hash", data={"algorithm": "crc32", "text": "abc"})
    assert r.status_code == 400


def test_password_strength_weak_vs_strong():
    weak_pw = "password123"
    r_weak = client.post("/api/password-strength", json={"password": weak_pw})
    assert r_weak.status_code == 200
    assert r_weak.headers.get("cache-control") == "no-store"
    weak = r_weak.json()
    assert weak_pw not in r_weak.text
    assert weak["score"] < 40
    assert len(weak["patterns"]) >= 2
    assert len(weak["recommendations"]) >= 1

    strong_pw = "K9#mP2$vL8!qR4@xZ7"
    r_strong = client.post("/api/password-strength", json={"password": strong_pw})
    assert r_strong.status_code == 200
    strong = r_strong.json()
    assert strong_pw not in r_strong.text
    assert strong["score"] >= 85
    assert strong["rating"] in ("Strong", "Very Strong")
    assert all(strong["checks"].values())
    assert strong["patterns"] == []


def test_password_strength_empty_input():
    r = client.post("/api/password-strength", json={"password": ""})
    assert r.status_code == 200
    body = r.json()
    assert body["score"] == 0
    assert body["length"] == 0
