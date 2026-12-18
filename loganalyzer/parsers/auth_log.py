"""Parser for sshd events in auth.log (classic syslog or ISO-8601 timestamps)."""
import hashlib
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime, timezone, tzinfo
from pathlib import Path

from pydantic import ValidationError

from loganalyzer.schema import Event

_MONTHS = {
    name: i
    for i, name in enumerate(
        ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"),
        start=1,
    )
}

# All patterns are anchored and use only simple, non-nested quantifiers (no ReDoS).
_PROG = r"(?P<prog>[A-Za-z0-9_.\-/]+)(?:\[(?P<pid>\d+)\])?"
_HEADER_SYSLOG = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2}) +(?P<day>\d{1,2}) (?P<time>\d{2}:\d{2}:\d{2}) "
    r"(?P<host>\S+) " + _PROG + r": (?P<msg>.*)$"
)
_HEADER_ISO = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?) "
    r"(?P<host>\S+) " + _PROG + r": (?P<msg>.*)$"
)

_IP = r"[0-9A-Fa-f:.]+"
_FAILED = re.compile(rf"^Failed (?P<method>\S+) for (?:invalid user )?(?P<user>\S+) from (?P<ip>{_IP}) port \d+")
_ACCEPTED = re.compile(rf"^Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>{_IP}) port \d+")
_INVALID_USER = re.compile(rf"^Invalid user (?P<user>\S*) from (?P<ip>{_IP})")

# OpenSSH >= 9.8 logs authentication from "sshd-session".
_SSH_PROGS = frozenset({"sshd", "sshd-session"})


@dataclass
class ParseStats:
    parsed: int = 0     # became an Event
    ignored: int = 0    # valid syslog line, but not an SSH auth event we handle
    unparsed: int = 0   # not a recognisable syslog line / impossible timestamp
    invalid: int = 0    # matched a pattern but failed schema validation (e.g. bad IP)

    @property
    def total(self) -> int:
        return self.parsed + self.ignored + self.unparsed + self.invalid


class AuthLogParser:
    """Turns auth.log lines into `Event` objects. `parse()` returns None when a
    line is not an event we care about; every outcome is counted in `stats`.

    Classic syslog timestamps carry no year, so `year` must be supplied (defaults
    to the current year); naive timestamps are interpreted in `tz` (default UTC).
    """

    def __init__(self, year: int | None = None, tz: tzinfo = timezone.utc):
        self.tz = tz
        self.year = year if year is not None else datetime.now(tz).year
        self.stats = ParseStats()

    # -- public API --------------------------------------------------------
    def parse(self, line: str, lineno: int = 0) -> Event | None:
        line = line.rstrip("\r\n")

        match = _HEADER_SYSLOG.match(line)
        ts = self._syslog_ts(match) if match else None
        if match is None:
            match = _HEADER_ISO.match(line)
            ts = self._iso_ts(match) if match else None
        if match is None or ts is None:
            self.stats.unparsed += 1
            return None

        if match["prog"] not in _SSH_PROGS:
            self.stats.ignored += 1
            return None

        classified = self._classify(match["msg"])
        if classified is None:
            self.stats.ignored += 1
            return None
        action, outcome, user, ip = classified

        host = match["host"]
        try:
            event = Event(
                event_id=self._event_id(lineno, host, ts, line),
                ts=ts,
                host=host,
                src_ip=ip,
                user=user,
                action=action,
                outcome=outcome,
                raw=line,
            )
        except ValidationError:
            self.stats.invalid += 1
            return None
        self.stats.parsed += 1
        return event

    def parse_lines(self, lines: Iterable[str]) -> Iterator[Event]:
        """Streaming parse: constant memory regardless of input size."""
        for lineno, line in enumerate(lines, start=1):
            event = self.parse(line, lineno)
            if event is not None:
                yield event

    def parse_file(self, path: str | Path) -> Iterator[Event]:
        with open(path, encoding="utf-8", errors="replace") as fh:
            yield from self.parse_lines(fh)

    # -- internals ---------------------------------------------------------
    @staticmethod
    def _classify(msg: str):
        if m := _FAILED.match(msg):
            return "ssh_login", "failure", m["user"], m["ip"]
        if m := _ACCEPTED.match(msg):
            return "ssh_login", "success", m["user"], m["ip"]
        if m := _INVALID_USER.match(msg):
            # Usually accompanies a "Failed ..." line for the same attempt, so it
            # gets its own action to avoid double counting in detectors.
            return "ssh_invalid_user", "failure", m["user"], m["ip"]
        return None

    def _syslog_ts(self, m: re.Match) -> datetime | None:
        month = _MONTHS.get(m["mon"])
        if month is None:
            return None
        hour, minute, second = (int(p) for p in m["time"].split(":"))
        try:
            return datetime(self.year, month, int(m["day"]), hour, minute, second, tzinfo=self.tz)
        except ValueError:
            return None

    def _iso_ts(self, m: re.Match) -> datetime | None:
        try:
            ts = datetime.fromisoformat(m["ts"].replace("Z", "+00:00"))
        except ValueError:
            return None
        return ts if ts.tzinfo else ts.replace(tzinfo=self.tz)

    @staticmethod
    def _event_id(lineno: int, host: str, ts: datetime, line: str) -> str:
        digest = hashlib.sha1(f"{lineno}|{host}|{ts.isoformat()}|{line}".encode("utf-8", "replace"))
        return digest.hexdigest()[:16]
