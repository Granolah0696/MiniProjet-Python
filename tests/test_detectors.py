from datetime import datetime, timedelta

import pytest

from detectors import (
    BruteForceDetector,
    CompromiseDetector,
    Detector,
    UserEnumerationDetector,
)
from engine import DetectionEngine
from models import EventType, LogEntry, Severity

BASE = datetime(2015, 12, 10, 8, 0, 0)
IP_A = "10.0.0.1"
IP_B = "10.0.0.2"


def entry(seconds, ip=IP_A, user="root", kind=EventType.FAILED_LOGIN, count=1):
    return LogEntry(BASE + timedelta(seconds=seconds), ip, user, kind, count)


def failures(offsets, ip=IP_A):
    return [entry(offset, ip=ip) for offset in offsets]


def test_detector_is_abstract():
    with pytest.raises(TypeError):
        Detector()


class TestBruteForce:
    def make(self, threshold=5, minutes=10):
        return BruteForceDetector(threshold, timedelta(minutes=minutes))

    def test_positive(self):
        alerts = self.make().detect(failures([0, 60, 120, 180, 240]))
        assert len(alerts) == 1
        alert = alerts[0]
        assert alert.ip == IP_A
        assert alert.event_count == 5
        assert alert.rule == "BRUTE_FORCE"
        assert alert.start == BASE
        assert alert.end == BASE + timedelta(seconds=240)

    def test_negative_below_threshold(self):
        assert self.make().detect(failures([0, 60, 120, 180])) == []

    def test_limit_exactly_at_threshold_triggers(self):
        assert len(self.make(threshold=3).detect(failures([0, 1, 2]))) == 1

    def test_limit_one_below_threshold_does_not_trigger(self):
        assert self.make(threshold=3).detect(failures([0, 1])) == []

    def test_limit_window_boundary_is_inclusive(self):
        events = failures([0, 150, 300, 450, 600])
        assert len(self.make().detect(events)) == 1

    def test_limit_one_second_past_window_does_not_trigger(self):
        events = failures([0, 150, 300, 450, 601])
        assert self.make().detect(events) == []

    def test_failures_spread_across_ips_are_not_merged(self):
        events = [entry(i * 10, ip=f"10.0.1.{i}") for i in range(10)]
        assert self.make().detect(events) == []

    def test_burst_produces_single_alert(self):
        alerts = self.make().detect(failures(range(0, 100, 5)))
        assert len(alerts) == 1
        assert alerts[0].event_count == 20

    def test_two_separated_bursts_produce_two_alerts(self):
        events = failures([0, 10, 20, 30, 40]) + failures([7200, 7210, 7220, 7230, 7240])
        assert len(self.make().detect(events)) == 2

    def test_repeat_count_is_weighted(self):
        events = [entry(0, count=5)]
        assert len(self.make().detect(events)) == 1

    def test_non_failure_events_are_ignored(self):
        events = [entry(i, kind=EventType.ACCEPTED_LOGIN) for i in range(10)]
        assert self.make().detect(events) == []

    def test_severity_grows_with_volume(self):
        low = self.make().detect(failures(range(5)))[0]
        medium = self.make().detect(failures(range(15)))[0]
        high = self.make().detect(failures(range(50)))[0]
        assert (low.severity, medium.severity, high.severity) == (
            Severity.LOW,
            Severity.MEDIUM,
            Severity.HIGH,
        )

    def test_invalid_parameters_are_rejected(self):
        with pytest.raises(ValueError):
            BruteForceDetector(0)
        with pytest.raises(ValueError):
            BruteForceDetector(5, timedelta(0))


class TestUserEnumeration:
    def users(self, names, ip=IP_A, kind=EventType.FAILED_LOGIN_INVALID_USER):
        return [entry(i, ip=ip, user=name, kind=kind) for i, name in enumerate(names)]

    def test_positive(self):
        alerts = UserEnumerationDetector(5).detect(self.users(list("abcde")))
        assert len(alerts) == 1
        assert alerts[0].ip == IP_A
        assert alerts[0].rule == "USER_ENUMERATION"
        assert "5 noms" in alerts[0].description

    def test_negative_same_user_repeated(self):
        assert UserEnumerationDetector(5).detect(self.users(["root"] * 20)) == []

    def test_limit_one_below_threshold(self):
        assert UserEnumerationDetector(5).detect(self.users(list("abcd"))) == []

    def test_limit_exactly_threshold(self):
        assert len(UserEnumerationDetector(5).detect(self.users(list("abcde")))) == 1

    def test_users_are_not_pooled_across_ips(self):
        events = self.users(list("abc"), ip=IP_A) + self.users(list("def"), ip=IP_B)
        assert UserEnumerationDetector(5).detect(events) == []

    def test_invalid_user_attempts_count_as_tries(self):
        events = self.users(list("abcde"), kind=EventType.INVALID_USER_ATTEMPT)
        assert len(UserEnumerationDetector(5).detect(events)) == 1

    def test_severity_rises_far_above_threshold(self):
        names = [f"user{i}" for i in range(15)]
        alert = UserEnumerationDetector(5).detect(self.users(names))[0]
        assert alert.severity is Severity.HIGH

    def test_events_without_username_are_skipped(self):
        events = [entry(i, user=None, kind=EventType.BREAK_IN_WARNING) for i in range(10)]
        assert UserEnumerationDetector(5).detect(events) == []


class TestCompromise:
    def make(self, min_failures=3, minutes=10):
        return CompromiseDetector(min_failures, timedelta(minutes=minutes))

    def success(self, seconds, ip=IP_A):
        return entry(seconds, ip=ip, user="fztu", kind=EventType.ACCEPTED_LOGIN)

    def test_positive(self):
        events = failures([0, 30, 60]) + [self.success(90)]
        alerts = self.make().detect(events)
        assert len(alerts) == 1
        assert alerts[0].severity is Severity.CRITICAL
        assert alerts[0].event_count == 4
        assert alerts[0].end == BASE + timedelta(seconds=90)
        assert "fztu" in alerts[0].description

    def test_negative_success_without_failures(self):
        assert self.make().detect([self.success(0)]) == []

    def test_limit_one_failure_below_minimum(self):
        events = failures([0, 30]) + [self.success(60)]
        assert self.make().detect(events) == []

    def test_limit_failures_outside_window_do_not_count(self):
        events = failures([0, 30, 60]) + [self.success(60 + 601)]
        assert self.make().detect(events) == []

    def test_limit_failures_exactly_at_window_edge_count(self):
        events = failures([0, 30, 60]) + [self.success(600)]
        assert len(self.make().detect(events)) == 1

    def test_failures_from_other_ip_do_not_count(self):
        events = failures([0, 30, 60], ip=IP_B) + [self.success(90, ip=IP_A)]
        assert self.make().detect(events) == []

    def test_invalid_parameters_are_rejected(self):
        with pytest.raises(ValueError):
            CompromiseDetector(0)


class TestEngine:
    def test_alerts_sorted_by_severity_then_date(self):
        early_low = failures([0, 1, 2, 3, 4], ip=IP_B)
        late_high = [entry(3600 + i, ip=IP_A) for i in range(60)]
        compromise = failures([7200, 7201, 7202], ip="10.0.0.3") + [
            entry(7203, ip="10.0.0.3", user="x", kind=EventType.ACCEPTED_LOGIN)
        ]
        engine = DetectionEngine(
            [
                BruteForceDetector(5, timedelta(minutes=10)),
                CompromiseDetector(3, timedelta(minutes=10)),
            ]
        )
        events = sorted(early_low + late_high + compromise, key=lambda e: e.timestamp)
        alerts = engine.run(events)
        severities = [alert.severity for alert in alerts]
        assert severities == sorted(severities, reverse=True)
        assert alerts[0].severity is Severity.CRITICAL
        assert alerts[-1].ip == IP_B

    def test_engine_accepts_a_generator(self):
        engine = DetectionEngine([BruteForceDetector(2, timedelta(minutes=1))])
        alerts = engine.run(e for e in failures([0, 1]))
        assert len(alerts) == 1

    def test_engine_with_no_detectors_returns_nothing(self):
        assert DetectionEngine([]).run(failures([0, 1, 2])) == []
