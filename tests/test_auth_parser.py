from datetime import datetime, timezone

import pytest

from loganalyzer.parsers.auth_log import AuthLogParser

UTC = timezone.utc


def syslog(msg: str, prog: str = "sshd[1234]", day: str = "16") -> str:
    return f"Dec {day} 10:15:01 srv1 {prog}: {msg}"


@pytest.fixture
def parser() -> AuthLogParser:
    return AuthLogParser(year=2026)


def test_failed_password_valid_user(parser):
    line = syslog("Failed password for root from 203.0.113.5 port 52144 ssh2")
    ev = parser.parse(line)
    assert ev is not None
    assert (ev.action, ev.outcome, ev.user, ev.host) == ("ssh_login", "failure", "root", "srv1")
    assert str(ev.src_ip) == "203.0.113.5"
    assert ev.ts == datetime(2026, 12, 16, 10, 15, 1, tzinfo=UTC)
    assert ev.raw == line


def test_failed_password_invalid_user(parser):
    ev = parser.parse(syslog("Failed password for invalid user admin from 198.51.100.7 port 40022 ssh2"))
    assert (ev.action, ev.outcome, ev.user) == ("ssh_login", "failure", "admin")
    assert str(ev.src_ip) == "198.51.100.7"


@pytest.mark.parametrize("method", ["password", "publickey", "keyboard-interactive/pam"])
def test_accepted_login(parser, method):
    ev = parser.parse(syslog(f"Accepted {method} for alice from 192.0.2.10 port 50000 ssh2"))
    assert (ev.action, ev.outcome, ev.user) == ("ssh_login", "success", "alice")


def test_invalid_user_line_is_separate_action(parser):
    ev = parser.parse(syslog("Invalid user oracle from 198.51.100.7 port 40022"))
    assert (ev.action, ev.outcome, ev.user) == ("ssh_invalid_user", "failure", "oracle")


def test_ipv6_source(parser):
    ev = parser.parse(syslog("Failed password for root from 2001:db8::1 port 2222 ssh2"))
    assert str(ev.src_ip) == "2001:db8::1"


def test_sshd_session_program_is_supported(parser):
    ev = parser.parse(syslog("Failed password for root from 203.0.113.5 port 1 ssh2", prog="sshd-session[77]"))
    assert ev is not None and ev.outcome == "failure"


def test_iso_timestamp_format(parser):
    line = "2026-12-16T10:15:01.123456+00:00 srv1 sshd[1]: Failed password for root from 203.0.113.5 port 1 ssh2"
    ev = parser.parse(line)
    assert ev.ts == datetime(2026, 12, 16, 10, 15, 1, 123456, tzinfo=UTC)


def test_single_digit_day_is_space_padded(parser):
    ev = parser.parse("Dec  6 10:15:01 srv1 sshd[1]: Failed password for root from 203.0.113.5 port 1 ssh2")
    assert ev.ts.day == 6


def test_year_is_configurable():
    ev = AuthLogParser(year=2024).parse(syslog("Failed password for root from 203.0.113.5 port 1 ssh2"))
    assert ev.ts.year == 2024


def test_other_programs_are_ignored(parser):
    assert parser.parse("Dec 16 10:15:01 srv1 CRON[1]: pam_unix(cron:session): session opened for user root") is None
    assert parser.stats.ignored == 1


def test_unhandled_sshd_message_is_ignored(parser):
    assert parser.parse(syslog("Connection closed by 203.0.113.5 port 22")) is None
    assert parser.stats.ignored == 1


@pytest.mark.parametrize("garbage", ["", "not a log line", "Dec 16 10:15:01", "\x00\x01\x02", "Dec 16 99:99:99 h sshd: x"])
def test_garbage_is_counted_as_unparsed_and_never_raises(parser, garbage):
    assert parser.parse(garbage) is None
    assert parser.stats.unparsed == 1


def test_impossible_date_is_unparsed(parser):
    assert parser.parse("Feb 30 10:00:00 srv1 sshd[1]: Failed password for root from 203.0.113.5 port 1 ssh2") is None
    assert parser.stats.unparsed == 1


def test_invalid_ip_fails_validation(parser):
    assert parser.parse(syslog("Failed password for root from 999.1.1.1 port 22 ssh2")) is None
    assert parser.stats.invalid == 1


def test_control_characters_are_neutralised(parser):
    ev = parser.parse(syslog("Failed password for \x1b[31mroot from 203.0.113.5 port 1 ssh2"))
    assert ev is not None
    assert "\x1b" not in ev.user and "\x1b" not in ev.raw


def test_event_id_is_deterministic_and_line_specific(parser):
    line = syslog("Failed password for root from 203.0.113.5 port 1 ssh2")
    a, b, c = parser.parse(line, 1), parser.parse(line, 1), parser.parse(line, 2)
    assert a.event_id == b.event_id
    assert a.event_id != c.event_id


def test_trailing_newline_is_stripped(parser):
    ev = parser.parse(syslog("Failed password for root from 203.0.113.5 port 1 ssh2") + "\r\n")
    assert not ev.raw.endswith(("\n", "\r"))


def test_parse_file_streams_events_and_counts_everything(parser, tmp_path):
    path = tmp_path / "auth.log"
    path.write_text(
        "\n".join(
            [
                syslog("Failed password for root from 203.0.113.5 port 1 ssh2"),
                syslog("Accepted publickey for bob from 192.0.2.1 port 2 ssh2"),
                "Dec 16 10:15:02 srv1 CRON[9]: something",
                "garbage",
                syslog("Failed password for root from 999.9.9.9 port 1 ssh2"),
            ]
        ),
        encoding="utf-8",
    )
    events = list(parser.parse_file(path))
    assert [e.outcome for e in events] == ["failure", "success"]
    s = parser.stats
    assert (s.parsed, s.ignored, s.unparsed, s.invalid, s.total) == (2, 1, 1, 1, 5)


def test_parse_file_tolerates_invalid_utf8(parser, tmp_path):
    path = tmp_path / "auth.log"
    path.write_bytes(syslog("Failed password for r\xffoot from 203.0.113.5 port 1 ssh2").encode("latin-1"))
    assert len(list(parser.parse_file(path))) == 1
