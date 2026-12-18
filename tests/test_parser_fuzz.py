import pytest

pytest.importorskip("hypothesis")
from hypothesis import given, strategies as st  # noqa: E402

from loganalyzer.parsers.auth_log import AuthLogParser  # noqa: E402

PREFIX = "Dec 16 10:15:01 srv1 sshd[1]: "


@given(st.text())
def test_arbitrary_text_never_raises(text):
    AuthLogParser(year=2026).parse(text)


@given(st.text(max_size=200))
def test_arbitrary_message_after_valid_header_never_raises(msg):
    for prefix in ("Failed password for ", "Accepted password for ", "Invalid user ", ""):
        AuthLogParser(year=2026).parse(PREFIX + prefix + msg)


@given(st.text(max_size=200))
def test_emitted_events_never_contain_control_chars(msg):
    ev = AuthLogParser(year=2026).parse(PREFIX + "Failed password for " + msg + " from 203.0.113.5 port 1 ssh2")
    if ev is not None:
        assert not any(ord(c) < 32 or ord(c) == 127 for c in (ev.user or "") + ev.raw)
