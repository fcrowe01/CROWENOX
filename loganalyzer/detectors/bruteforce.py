"""SSH brute-force rule: N login failures within W seconds from the same source IP."""
from collections import deque
from collections.abc import Iterable, Iterator
from datetime import datetime, timedelta

from loganalyzer.schema import Alert, Event

RULE_ID = "ssh-bruteforce"


class BruteForceDetector:
    """Sliding-window, per-IP detector.

    * Window is inclusive: N failures whose first-to-last span is <= W seconds fire.
    * Only `action == "ssh_login"` failures count ("Invalid user" lines are a
      separate action, so one attempt is never counted twice).
    * After an alert, the same IP is suppressed for `cooldown_seconds` (dedup).
    * Input is assumed to be (roughly) time-ordered; time is taken from the events
      themselves, so replaying a file is deterministic.
    * State is bounded: idle IPs are garbage-collected every `gc_every` events.
    """

    def __init__(
        self,
        threshold: int = 10,
        window_seconds: int = 60,
        cooldown_seconds: int = 300,
        gc_every: int = 1024,
    ):
        if threshold < 1 or window_seconds < 1 or cooldown_seconds < 0 or gc_every < 1:
            raise ValueError("threshold/window_seconds/gc_every must be >= 1 and cooldown_seconds >= 0")
        self.threshold = threshold
        self.window_seconds = window_seconds
        self.cooldown_seconds = cooldown_seconds
        self._window = timedelta(seconds=window_seconds)
        self._cooldown = timedelta(seconds=cooldown_seconds)
        self._gc_every = gc_every
        self._failures: dict[str, deque[tuple[datetime, str, str | None]]] = {}
        self._last_alert: dict[str, datetime] = {}
        self._seen = 0

    @property
    def tracked_ips(self) -> int:
        return len(self._failures)

    def process(self, event: Event) -> Alert | None:
        self._seen += 1
        if self._seen % self._gc_every == 0:
            self._gc(event.ts)

        if event.action != "ssh_login" or event.outcome != "failure" or event.src_ip is None:
            return None

        ip = str(event.src_ip)
        window = self._failures.setdefault(ip, deque())
        window.append((event.ts, event.event_id, event.user))

        cutoff = event.ts - self._window
        while window and window[0][0] < cutoff:
            window.popleft()

        if len(window) < self.threshold:
            return None

        last = self._last_alert.get(ip)
        if last is not None and event.ts - last < self._cooldown:
            return None
        self._last_alert[ip] = event.ts

        return Alert(
            rule_id=RULE_ID,
            severity="high",
            ts=event.ts,
            window_start=window[0][0],
            src_ip=event.src_ip,
            count=len(window),
            threshold=self.threshold,
            window_seconds=self.window_seconds,
            users=sorted({user for _, _, user in window if user}),
            event_ids=[event_id for _, event_id, _ in window],
            dedup_key=f"{RULE_ID}:{ip}",
        )

    def detect(self, events: Iterable[Event]) -> Iterator[Alert]:
        for event in events:
            alert = self.process(event)
            if alert is not None:
                yield alert

    def _gc(self, now: datetime) -> None:
        stale_before = now - self._window
        for ip in [ip for ip, w in self._failures.items() if not w or w[-1][0] < stale_before]:
            del self._failures[ip]
        cooldown_before = now - self._cooldown
        for ip in [ip for ip, ts in self._last_alert.items() if ts < cooldown_before]:
            del self._last_alert[ip]
