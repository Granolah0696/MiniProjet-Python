from datetime import datetime, timedelta

import pandas as pd
import pytest

from ml_detector import (
    FEATURES,
    Comparison,
    IsolationForestDetector,
    build_features,
    compare,
)
from models import Alert, EventType, LogEntry, Severity

BASE = datetime(2015, 12, 10, 8, 0, 0)


def failure(seconds, ip, user="root", count=1, invalid=False):
    kind = EventType.FAILED_LOGIN_INVALID_USER if invalid else EventType.FAILED_LOGIN
    return LogEntry(BASE + timedelta(seconds=seconds), ip, user, kind, count)


def background(n_ips=30):
    entries = []
    for i in range(n_ips):
        ip = f"10.1.0.{i + 1}"
        entries.append(failure(i * 60, ip))
        entries.append(failure(i * 60 + 30, ip))
    return entries


def attacker(ip="10.9.9.9"):
    return [
        failure(5000 + i, ip, user=f"user{i % 40}", invalid=True) for i in range(400)
    ]


def make_alert(rule, ip):
    return Alert(Severity.LOW, rule, ip, 1, BASE, BASE, "x")


def test_build_features_aggregates_per_ip():
    entries = [
        failure(0, "1.1.1.1", user="a"),
        failure(60, "1.1.1.1", user="b", invalid=True),
        failure(120, "1.1.1.1", user="a", count=2),
        LogEntry(BASE, "9.9.9.9", "x", EventType.ACCEPTED_LOGIN),
    ]
    features = build_features(entries)
    assert list(features.index) == ["1.1.1.1"]
    row = features.loc["1.1.1.1"]
    assert row["failures"] == 4
    assert row["distinct_users"] == 2
    assert row["invalid_ratio"] == pytest.approx(0.25)
    assert row["duration_seconds"] == 120
    assert row["rate_per_minute"] == pytest.approx(2.0)


def test_build_features_handles_no_failures():
    assert build_features([]).empty


def test_obvious_outlier_is_flagged():
    detector = IsolationForestDetector(contamination=0.05)
    alerts = detector.detect(background() + attacker())
    assert [alert.ip for alert in alerts] == ["10.9.9.9"]
    assert alerts[0].rule == "ANOMALY_ISOLATION_FOREST"
    assert alerts[0].severity is Severity.MEDIUM
    assert detector.scores.idxmax() == "10.9.9.9"


def test_detection_is_deterministic():
    entries = background() + attacker()
    first = [a.ip for a in IsolationForestDetector(0.1).detect(entries)]
    second = [a.ip for a in IsolationForestDetector(0.1).detect(entries)]
    assert first == second


def test_too_few_ips_returns_nothing():
    detector = IsolationForestDetector(min_ips=10)
    assert detector.detect(background(5)) == []
    assert detector.scores.empty


@pytest.mark.parametrize("value", [0, -0.1, 0.6])
def test_invalid_contamination_is_rejected(value):
    with pytest.raises(ValueError):
        IsolationForestDetector(contamination=value)


def test_invalid_min_ips_is_rejected():
    with pytest.raises(ValueError):
        IsolationForestDetector(min_ips=1)


def test_compare_metrics():
    rules = [
        make_alert("BRUTE_FORCE", "a"),
        make_alert("USER_ENUMERATION", "b"),
        make_alert("BRUTE_FORCE", "c"),
    ]
    ml = [make_alert("ANOMALY_ISOLATION_FOREST", ip) for ip in ("a", "b", "d", "e")]
    scores = pd.Series({"a": 0.9, "d": 0.8, "b": 0.7, "e": 0.6, "c": 0.1, "f": 0.0})
    result = compare(rules, ml, scores)
    assert isinstance(result, Comparison)
    assert result.both == {"a", "b"}
    assert result.only_rules == {"c"}
    assert result.only_ml == {"d", "e"}
    assert result.precision == pytest.approx(0.5)
    assert result.recall == pytest.approx(2 / 3)
    assert result.jaccard == pytest.approx(2 / 5)
    assert result.total_ips == 6
    assert result.top_k == 3
    assert result.top_k_overlap == 2


def test_compare_with_no_alerts_gives_zeroes():
    result = compare([], [], pd.Series(dtype="float64"))
    assert (result.precision, result.recall, result.jaccard) == (0.0, 0.0, 0.0)
    assert result.top_k == 0


def test_feature_list_matches_frame_columns():
    frame = build_features(background(3))
    assert all(name in frame.columns for name in FEATURES)
