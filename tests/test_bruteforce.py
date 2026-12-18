import itertools
from datetime import datetime, timedelta, timezone

import pytest

from loganalyzer.detectors.bruteforce import RULE_ID, BruteForceDetector
from loganalyzer.schema import Event

T0 = datetime(2026, 12, 16, 10, 0, 0, tzinfo=timezone.utc)
_ids = itertools.count()


def ev(offset, ip="203.0.113.5", user="root", action="ssh_login", outcome="failure") -> Event:
    n = next(_ids)
    return Event(
        event_id=f"e{n}", ts=T0 + timedelta(seconds=offset), host="srv1", src_ip=ip,
        user=user, action=action, outcome=outcome, raw=f"raw {n}",
    )


def run(events, **kwargs):
    return list(BruteForceDetector(**kwargs).detect(events))


def test_alerts_on_tenth_failure_within_window():
    events = [ev(i) for i in range(10)]
    alerts = run(events)
    assert len(alerts) == 1
    a = alerts[0]
    assert (a.rule_id, a.severity, a.count, a.threshold, a.window_seconds) == (RULE_ID, "high", 10, 10, 60)
    assert str(a.src_ip) == "203.0.113.5"
    assert a.ts == T0 + timedelta(seconds=9) and a.window_start == T0
    assert a.event_ids == [e.event_id for e in events]
    assert a.dedup_key == f"{RULE_ID}:203.0.113.5"


def test_nine_failures_do_not_alert():
    assert run([ev(i) for i in range(9)]) == []


def test_window_boundary_is_inclusive():
    assert len(run([ev(o) for o in (0, 1, 2, 3, 4, 5, 6, 7, 8, 60)])) == 1


def test_just_outside_window_does_not_alert():
    assert run([ev(o) for o in (0, 1, 2, 3, 4, 5, 6, 7, 8, 61)]) == []


def test_slow_attack_below_rate_does_not_alert():
    # one failure every 7 s -> at most 9 inside any 60 s window
    assert run([ev(i * 7) for i in range(100)]) == []


def test_ips_are_tracked_independently():
    events = []
    for i in range(5):
        events += [ev(i, ip="203.0.113.1"), ev(i, ip="203.0.113.2")]
    assert run(events) == []


def test_ipv6_is_supported():
    assert len(run([ev(i, ip="2001:db8::1") for i in range(10)])) == 1


def test_successes_invalid_user_and_missing_ip_are_not_counted():
    assert run([ev(i, outcome="success") for i in range(20)]) == []
    assert run([ev(i, action="ssh_invalid_user") for i in range(20)]) == []
    assert run([ev(i, ip=None) for i in range(20)]) == []


def test_success_in_between_neither_counts_nor_resets():
    events = [ev(i) for i in range(9)] + [ev(9, outcome="success"), ev(10)]
    assert len(run(events)) == 1


def test_sustained_attack_alerts_once_within_cooldown():
    assert len(run([ev(i) for i in range(60)])) == 1


def test_second_burst_within_cooldown_is_suppressed():
    assert len(run([ev(i) for i in range(10)] + [ev(100 + i) for i in range(10)])) == 1


def test_second_burst_after_cooldown_alerts_again():
    alerts = run([ev(i) for i in range(10)] + [ev(400 + i) for i in range(10)])
    assert len(alerts) == 2
    assert alerts[1].ts == T0 + timedelta(seconds=409)


def test_users_are_distinct_and_sorted():
    events = [ev(i, user="root" if i % 2 else "admin") for i in range(10)]
    assert run(events)[0].users == ["admin", "root"]


def test_custom_threshold_and_window():
    assert len(run([ev(i) for i in range(3)], threshold=3, window_seconds=5)) == 1
    assert run([ev(i * 3) for i in range(3)], threshold=3, window_seconds=5) == []


def test_replay_is_deterministic():
    events = [ev(i) for i in range(30)] + [ev(500 + i, ip="203.0.113.9") for i in range(12)]
    assert run(events) == run(events)


def test_idle_ips_are_garbage_collected():
    det = BruteForceDetector(gc_every=10)
    for i in range(1, 101):
        det.process(ev(0, ip=f"198.51.100.{i}"))
    assert det.tracked_ips == 100
    for i in range(10):
        det.process(ev(1000 + i, ip="203.0.113.250"))
    assert det.tracked_ips <= 2


@pytest.mark.parametrize("kwargs", [{"threshold": 0}, {"window_seconds": 0}, {"cooldown_seconds": -1}, {"gc_every": 0}])
def test_invalid_configuration_is_rejected(kwargs):
    with pytest.raises(ValueError):
        BruteForceDetector(**kwargs)
