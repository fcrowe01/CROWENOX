import os

import pytest

pytest.importorskip("fastapi")
try:
    import httpx2  # noqa: F401
except ImportError:
    pytest.importorskip("httpx")
pytest.importorskip("multipart")

from fastapi.testclient import TestClient  # noqa: E402

from loganalyzer import auth, sandbox, web  # noqa: E402


def test_parser_handles_pipes_chains_quotes_and_redirections():
    parsed = sandbox.parse_pipeline('grep -i "failed password" /var/log/auth.log | awk \'{print $(NF-3)}\' && echo done 2>/dev/null')
    assert len(parsed) == 2
    assert len(parsed[0]) == 2
    assert parsed[0][0] == ["grep", "-i", "failed password", "/var/log/auth.log"]
    assert parsed[1][0] == ["echo", "done"]


def test_fake_fs_and_basic_shell_commands():
    sb = sandbox.SandboxSession()
    assert sb.execute("pwd")["output"] == "/home/analyst"
    assert sb.execute("whoami")["output"] == "analyst"
    assert sb.execute("echo hello crowenox")["output"] == "hello crowenox"
    assert "notes.txt" in sb.execute("ls")["output"]
    assert ".ssh" in sb.execute("ls -la")["output"]

    assert sb.execute("cd /var/log")["exit_code"] == 0
    assert sb.execute("pwd")["output"] == "/var/log"
    assert "Failed password" in sb.execute("cat auth.log")["output"]

    assert sb.execute("cd /does-not-exist")["exit_code"] == 1
    assert sb.execute("clear")["clear"] is True
    assert "pwd" in sb.execute("history")["output"]
    assert "CROWENOX Simulated Terminal Sandbox" in sb.execute("help")["output"]


def test_unknown_command_returns_command_not_found():
    sb = sandbox.SandboxSession()
    r = sb.execute("nonexistent_tool --flag")
    assert r["exit_code"] == 127
    assert "command not found" in r["output"]


@pytest.mark.parametrize(
    "dangerous",
    ["rm -rf /", "dd if=/dev/zero of=/dev/sda", "shutdown -h now", "python3 -c 'print(1)'", "bash", "nc 127.0.0.1 4444", ":(){ :|:& };:"],
)
def test_dangerous_commands_are_blocked_with_educational_message(dangerous):
    sb = sandbox.SandboxSession()
    r = sb.execute(dangerous)
    assert r["blocked"] is True
    assert r["exit_code"] == 126
    assert "SANDBOX BLOCKED" in r["output"]


@pytest.mark.parametrize(
    ("cmd", "expected"),
    [
        ('grep -i "failed password" /var/log/auth.log', "203.0.113.5"),
        ("chmod 600 ~/.ssh/id_ed25519", "600"),
        ("sudo chown root:adm /var/log/auth.log", "root:adm"),
        ("ssh analyst@127.0.0.1", "SIMULATED SSH"),
        ("ps aux", "sshd"),
        ("find / -perm -4000", "/usr/bin/passwd"),
        ("sha256sum -c checksums.sha256", "notes.txt: OK"),
        ("ping -c 2 127.0.0.1", "0% packet loss"),
        ("traceroute 127.0.0.1", "gateway.crowenox.lab"),
        ("nmap -sV 127.0.0.1", "22/tcp"),
        ("netstat -tulnp", "LISTEN"),
        ("ss -tulpn", "LISTEN"),
        ("journalctl -u ssh", "Failed password"),
        ('grep "Failed password" /var/log/auth.log | awk \'{print $(NF-3)}\' | sort | uniq -c', "203.0.113.5"),
        ("sudo ufw limit 22/tcp", "ufw limit 22/tcp"),
        ("dig +short TXT example.com", "v=spf1"),
        ("curl -I http://127.0.0.1:8000/login", "HTTP/1.1 200 OK"),
        ("sudo tcpdump -i eth0 tcp port 22", "packets captured"),
        ("openssl s_client -connect localhost:443", "TLSv1.3"),
        ("sudo iptables -L -n", "Chain INPUT"),
        ("sudo lsof -iTCP -nP", "uvicorn"),
        ("sudo auditctl -w /etc/passwd -p wa -k id", "audit rule added"),
        ("strings suspicious.bin", "c2.example.invalid"),
        ("sudo sysctl -w net.ipv4.tcp_syncookies=1", "net.ipv4.tcp_syncookies = 1"),
        ("tar -czf evidence.tar.gz /var/log/auth.log", "evidence.tar.gz"),
        ("gpg -c evidence.tar.gz", "evidence.tar.gz.gpg"),
    ],
)
def test_all_syllabus_commands_simulate_realistically(cmd, expected):
    sb = sandbox.SandboxSession()
    r = sb.execute(cmd)
    assert r["exit_code"] == 0, f"{cmd} failed: {r['output']}"
    assert expected in r["output"]


def test_challenge_validation_passes_and_fails_accurately():
    sb = sandbox.SandboxSession()

    # Wrong command for B-01 does not pass
    r_fail = sb.execute("ls", lesson_id="B-01")
    assert r_fail["challenge_passed"] is False

    # Correct command for B-01 passes
    r_ok = sb.execute('grep -i "failed password" /var/log/auth.log', lesson_id="B-01")
    assert r_ok["challenge_passed"] is True
    assert "B-01" in r_ok["challenge_message"]

    # B-02 verifies actual FakeFS permission change to 600
    assert sb.execute("chmod 644 ~/.ssh/id_ed25519", lesson_id="B-02")["challenge_passed"] is False
    assert sb.execute("chmod 600 ~/.ssh/id_ed25519", lesson_id="B-02")["challenge_passed"] is True

    # Intermediate & Advanced challenges
    assert sb.execute("nmap -sV 127.0.0.1", lesson_id="I-01")["challenge_passed"] is True
    assert sb.execute("sudo tcpdump -i eth0 tcp port 22", lesson_id="A-01")["challenge_passed"] is True


def test_sandbox_api_endpoints_and_academy_ui(tmp_path, monkeypatch):
    db_file = tmp_path / "crowenox_sb.db"
    monkeypatch.setattr(auth, "DB_PATH", db_file)
    auth.reset_rate_limiter()
    auth.init_db(db_file)

    anon = TestClient(web.app)
    assert anon.get("/api/academy/challenges").status_code == 401
    assert anon.post("/api/academy/sandbox/exec", json={"command": "pwd"}).status_code == 401
    assert anon.post("/api/academy/sandbox/reset").status_code == 401

    client = TestClient(web.app)
    assert client.post("/login", json={"username": "CROWE", "password": os.environ["ADMIN_PASSWORD"]}, follow_redirects=False).status_code == 303

    html = client.get("/academy").text
    assert "Simulated sandbox — no real commands are executed." in html
    assert "Practice" in html

    ch = client.get("/api/academy/challenges")
    assert ch.status_code == 200
    assert len(ch.json()["challenges"]) == 24

    r_exec = client.post("/api/academy/sandbox/exec", json={"command": "chmod 600 ~/.ssh/id_ed25519", "lesson_id": "B-02"})
    assert r_exec.status_code == 200
    assert r_exec.json()["challenge_passed"] is True

    r_reset = client.post("/api/academy/sandbox/reset")
    assert r_reset.status_code == 200
    assert r_reset.json()["status"] == "reset"


def test_sandbox_includes_back_to_academy_link(tmp_path, monkeypatch):
    db_file = tmp_path / "crowenox_sb_nav.db"
    monkeypatch.setattr(auth, "DB_PATH", db_file)
    auth.reset_rate_limiter()
    auth.init_db(db_file)

    client = TestClient(web.app)
    assert client.post("/login", json={"username": "CROWE", "password": os.environ["ADMIN_PASSWORD"]}, follow_redirects=False).status_code == 303

    html = client.get("/academy").text
    assert 'id="sb-back-academy"' in html
    assert 'href="/academy"' in html
    assert "Back to Academy" in html
    assert 'href="/">' in html and "PORTAL" in html
