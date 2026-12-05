from abc import ABC, abstractmethod
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from models import (
    FAILURE_TYPES,
    Alert,
    EventType,
    LogEntry,
    Severity,
)


class _SlidingWindow:
    __slots__ = ("items", "total")

    def __init__(self) -> None:
        self.items: deque[tuple[datetime, int]] = deque()
        self.total = 0

    def expire(self, now: datetime, span: timedelta) -> None:
        while self.items and now - self.items[0][0] > span:
            self.total -= self.items.popleft()[1]

    def add(self, moment: datetime, weight: int) -> None:
        self.items.append((moment, weight))
        self.total += weight

    def first_moment(self) -> datetime:
        return self.items[0][0]


@dataclass(slots=True)
class _Episode:
    start: datetime
    end: datetime
    count: int


def _minutes(span: timedelta) -> str:
    return f"{span.total_seconds() / 60:g}"


class Detector(ABC):
    rule_name = "ABSTRACT"

    @abstractmethod
    def detect(self, entries: Sequence[LogEntry]) -> list[Alert]:
        raise NotImplementedError


class BruteForceDetector(Detector):
    rule_name = "BRUTE_FORCE"

    def __init__(
        self,
        threshold: int = 5,
        window: timedelta = timedelta(minutes=10),
    ) -> None:
        if threshold < 1:
            raise ValueError("threshold must be at least 1")
        if window <= timedelta(0):
            raise ValueError("window must be positive")
        self.threshold = threshold
        self.window = window

    def detect(self, entries: Sequence[LogEntry]) -> list[Alert]:
        windows: dict[str, _SlidingWindow] = {}
        episodes: dict[str, _Episode] = {}
        alerts: list[Alert] = []
        for entry in entries:
            if not entry.is_failure:
                continue
            state = windows.setdefault(entry.ip, _SlidingWindow())
            state.expire(entry.timestamp, self.window)
            if entry.ip in episodes and state.total < self.threshold:
                alerts.append(self._make_alert(entry.ip, episodes.pop(entry.ip)))
            state.add(entry.timestamp, entry.count)
            if state.total < self.threshold:
                continue
            episode = episodes.get(entry.ip)
            if episode is None:
                episodes[entry.ip] = _Episode(
                    state.first_moment(), entry.timestamp, state.total
                )
            else:
                episode.end = entry.timestamp
                episode.count += entry.count
        for ip, episode in episodes.items():
            alerts.append(self._make_alert(ip, episode))
        return alerts

    def _severity(self, count: int) -> Severity:
        if count >= 10 * self.threshold:
            return Severity.HIGH
        if count >= 3 * self.threshold:
            return Severity.MEDIUM
        return Severity.LOW

    def _make_alert(self, ip: str, episode: _Episode) -> Alert:
        return Alert(
            severity=self._severity(episode.count),
            rule=self.rule_name,
            ip=ip,
            event_count=episode.count,
            start=episode.start,
            end=episode.end,
            description=(
                f"{episode.count} échecs d'authentification, au moins "
                f"{self.threshold} dans une fenêtre de {_minutes(self.window)} min"
            ),
        )


class UserEnumerationDetector(Detector):
    rule_name = "USER_ENUMERATION"

    _ATTEMPT_TYPES = FAILURE_TYPES | {EventType.INVALID_USER_ATTEMPT}

    def __init__(self, min_users: int = 5) -> None:
        if min_users < 1:
            raise ValueError("min_users must be at least 1")
        self.min_users = min_users

    def detect(self, entries: Sequence[LogEntry]) -> list[Alert]:
        users: dict[str, set[str]] = {}
        spans: dict[str, list[datetime]] = {}
        failures: dict[str, int] = {}
        for entry in entries:
            if entry.event_type not in self._ATTEMPT_TYPES:
                continue
            if entry.username is None:
                continue
            users.setdefault(entry.ip, set()).add(entry.username)
            span = spans.setdefault(entry.ip, [entry.timestamp, entry.timestamp])
            span[0] = min(span[0], entry.timestamp)
            span[1] = max(span[1], entry.timestamp)
            if entry.is_failure:
                failures[entry.ip] = failures.get(entry.ip, 0) + entry.count
        alerts = []
        for ip, names in users.items():
            if len(names) < self.min_users:
                continue
            severity = (
                Severity.HIGH
                if len(names) >= 3 * self.min_users
                else Severity.MEDIUM
            )
            samples = ", ".join(sorted(names)[:5])
            alerts.append(
                Alert(
                    severity=severity,
                    rule=self.rule_name,
                    ip=ip,
                    event_count=failures.get(ip, 0),
                    start=spans[ip][0],
                    end=spans[ip][1],
                    description=(
                        f"{len(names)} noms d'utilisateur distincts essayés "
                        f"(par exemple : {samples})"
                    ),
                )
            )
        return alerts


class CompromiseDetector(Detector):
    rule_name = "POSSIBLE_COMPROMISE"

    def __init__(
        self,
        min_failures: int = 3,
        window: timedelta = timedelta(minutes=10),
    ) -> None:
        if min_failures < 1:
            raise ValueError("min_failures must be at least 1")
        if window <= timedelta(0):
            raise ValueError("window must be positive")
        self.min_failures = min_failures
        self.window = window

    def detect(self, entries: Sequence[LogEntry]) -> list[Alert]:
        windows: dict[str, _SlidingWindow] = {}
        alerts: list[Alert] = []
        for entry in entries:
            if entry.is_failure:
                state = windows.setdefault(entry.ip, _SlidingWindow())
                state.expire(entry.timestamp, self.window)
                state.add(entry.timestamp, entry.count)
                continue
            if entry.event_type is not EventType.ACCEPTED_LOGIN:
                continue
            state = windows.get(entry.ip)
            if state is None:
                continue
            state.expire(entry.timestamp, self.window)
            if state.total < self.min_failures:
                continue
            alerts.append(
                Alert(
                    severity=Severity.CRITICAL,
                    rule=self.rule_name,
                    ip=entry.ip,
                    event_count=state.total + 1,
                    start=state.first_moment(),
                    end=entry.timestamp,
                    description=(
                        f"connexion réussie de l'utilisateur {entry.username} "
                        f"après {state.total} échecs en moins de "
                        f"{_minutes(self.window)} min depuis la même adresse"
                    ),
                )
            )
        return alerts
