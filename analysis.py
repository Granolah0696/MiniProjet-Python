from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime

import pandas as pd

from models import FAILURE_TYPES, EventType, LogEntry

FAILURE_VALUES = sorted(event.value for event in FAILURE_TYPES)
EMPTY_USER_LABEL = "(vide)"


@dataclass(frozen=True)
class AnalysisResult:
    total_failures: int
    invalid_user_failures: int
    invalid_user_ratio: float
    successes: int
    distinct_ips: int
    failing_ips: int
    period_start: datetime | None
    period_end: datetime | None
    ip_failures: pd.Series
    top_ips: pd.Series
    top_ips_share: float
    hourly: pd.Series
    top_users: pd.Series
    root_share: float


def entries_to_frame(entries: Iterable[LogEntry]) -> pd.DataFrame:
    records = [
        {
            "timestamp": entry.timestamp,
            "ip": entry.ip,
            "username": entry.username,
            "event_type": entry.event_type.value,
            "count": entry.count,
        }
        for entry in entries
    ]
    frame = pd.DataFrame.from_records(
        records, columns=["timestamp", "ip", "username", "event_type", "count"]
    )
    frame["timestamp"] = pd.to_datetime(frame["timestamp"])
    frame["count"] = frame["count"].astype("int64")
    return frame


def _ratio(part: int, whole: int) -> float:
    return part / whole if whole else 0.0


def analyze(frame: pd.DataFrame) -> AnalysisResult:
    failures = frame[frame["event_type"].isin(FAILURE_VALUES)]
    total_failures = int(failures["count"].sum())
    invalid_mask = failures["event_type"] == EventType.FAILED_LOGIN_INVALID_USER.value
    invalid_failures = int(failures.loc[invalid_mask, "count"].sum())
    successes = int(
        frame.loc[
            frame["event_type"] == EventType.ACCEPTED_LOGIN.value, "count"
        ].sum()
    )

    per_ip = (
        failures.groupby("ip")["count"]
        .sum()
        .sort_values(ascending=False, kind="stable")
    )
    top_ips = per_ip.head(10)

    hourly = (
        failures.groupby(failures["timestamp"].dt.hour)["count"]
        .sum()
        .reindex(range(24), fill_value=0)
    )
    hourly.index.name = "hour"

    named = failures.dropna(subset=["username"]).copy()
    named["username"] = named["username"].replace("", EMPTY_USER_LABEL)
    top_users = (
        named.groupby("username")["count"]
        .sum()
        .sort_values(ascending=False, kind="stable")
        .head(10)
    )

    root_total = int(failures.loc[failures["username"] == "root", "count"].sum())

    has_rows = not frame.empty
    return AnalysisResult(
        total_failures=total_failures,
        invalid_user_failures=invalid_failures,
        invalid_user_ratio=_ratio(invalid_failures, total_failures),
        successes=successes,
        distinct_ips=int(frame["ip"].nunique()),
        failing_ips=int(per_ip.shape[0]),
        period_start=frame["timestamp"].min().to_pydatetime() if has_rows else None,
        period_end=frame["timestamp"].max().to_pydatetime() if has_rows else None,
        ip_failures=per_ip,
        top_ips=top_ips,
        top_ips_share=_ratio(int(top_ips.sum()), total_failures),
        hourly=hourly,
        top_users=top_users,
        root_share=_ratio(root_total, total_failures),
    )
