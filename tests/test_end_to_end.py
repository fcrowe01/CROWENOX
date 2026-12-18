import json

from loganalyzer.cli import main

IP = "203.0.113.5"


def make_log(n: int) -> str:
    lines = ["Dec 16 09:59:58 srv1 CRON[1]: pam_unix(cron:session): session opened for user root"]
    for i in range(n):
        lines.append(f"Dec 16 10:00:{i:02d} srv1 sshd[99]: Invalid user admin from {IP} port {40000 + i}")
        lines.append(f"Dec 16 10:00:{i:02d} srv1 sshd[99]: Failed password for invalid user admin from {IP} port {40000 + i} ssh2")
    lines.append(f"Dec 16 10:01:30 srv1 sshd[99]: Accepted publickey for bob from 192.0.2.1 port 5 ssh2")
    return "\n".join(lines) + "\n"


def run_cli(tmp_path, capsys, n, *extra):
    path = tmp_path / "auth.log"
    path.write_text(make_log(n), encoding="utf-8")
    code = main([str(path), "--year", "2026", *extra])
    captured = capsys.readouterr()
    return code, [json.loads(l) for l in captured.out.splitlines() if l], captured.err


def test_twelve_failures_produce_exactly_one_alert(tmp_path, capsys):
    code, alerts, err = run_cli(tmp_path, capsys, 12)
    assert code == 0
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "ssh-bruteforce"
    assert alerts[0]["src_ip"] == IP
    assert alerts[0]["count"] == 10
    assert "alerts=1" in err


def test_invalid_user_lines_do_not_double_count(tmp_path, capsys):
    _, alerts, _ = run_cli(tmp_path, capsys, 9)  # 9 failed + 9 invalid-user lines
    assert alerts == []


def test_text_format(tmp_path, capsys):
    path = tmp_path / "auth.log"
    path.write_text(make_log(10), encoding="utf-8")
    assert main([str(path), "--year", "2026", "--format", "text"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("[HIGH]") and f"src={IP}" in out


def test_missing_file_and_bad_config_return_error_code(tmp_path, capsys):
    assert main([str(tmp_path / "nope.log")]) == 2
    assert main([str(tmp_path / "nope.log"), "--threshold", "0"]) == 2
