import ipaddress
import re
from collections import Counter
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path

from models import EventType, LogEntry

DEFAULT_YEAR = 2015

MONTHS = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}

IP_PATTERN = r"\d{1,3}(?:\.\d{1,3}){3}"

LINE_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})\s+"
    r"\S+\s+sshd\[\d+\]:\s+(?P<message>.*)$"
)
REPEAT_RE = re.compile(
    r"^message repeated (?P<count>\d+) times: \[\s*(?P<inner>.*?)\s*\]$"
)
FAILED_RE = re.compile(
    r"^Failed password for (?P<invalid>invalid user )?(?P<user>.*?) "
    rf"from (?P<ip>{IP_PATTERN}) port \d+ ssh2$"
)
ACCEPTED_RE = re.compile(
    r"^Accepted (?:password|publickey|keyboard-interactive/pam) "
    rf"for (?P<user>.*?) from (?P<ip>{IP_PATTERN}) port \d+ ssh2"
)
INVALID_USER_RE = re.compile(
    rf"^Invalid user (?P<user>.*?) from (?P<ip>{IP_PATTERN})$"
)
BREAK_IN_RE = re.compile(
    r"^reverse mapping checking getaddrinfo for \S+ "
    rf"\[(?P<ip>{IP_PATTERN})\] failed - POSSIBLE BREAK-IN ATTEMPT!$"
)


def is_valid_ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return True


class LogParser:
    def __init__(self, year: int = DEFAULT_YEAR) -> None:
        self.base_year = year
        self.lines_read = 0
        self.lines_recognized = 0
        self.lines_ignored = 0
        self.event_counts: Counter = Counter()
        self._year = year
        self._last_month: int | None = None

    def reset(self) -> None:
        self.lines_read = 0
        self.lines_recognized = 0
        self.lines_ignored = 0
        self.event_counts = Counter()
        self._year = self.base_year
        self._last_month = None

    @staticmethod
    def read_lines(path: Path) -> Iterator[str]:
        with Path(path).open(encoding="utf-8", errors="replace") as handle:
            for line in handle:
                yield line

    def parse(self, path: Path) -> Iterator[LogEntry]:
        self.reset()
        for line in self.read_lines(path):
            entry = self.process_line(line)
            if entry is not None:
                yield entry

    def process_line(self, line: str) -> LogEntry | None:
        self.lines_read += 1
        entry = self.parse_line(line)
        if entry is None:
            self.lines_ignored += 1
            return None
        self.lines_recognized += 1
        self.event_counts[entry.event_type] += 1
        return entry

    def parse_line(self, line: str) -> LogEntry | None:
        match = LINE_RE.match(line.rstrip("\r\n"))
        if match is None:
            return None
        message = match.group("message")
        count = 1
        repeat = REPEAT_RE.match(message)
        if repeat is not None:
            count = int(repeat.group("count"))
            message = repeat.group("inner")
        classified = self._classify(message)
        if classified is None:
            return None
        event_type, username, ip = classified
        if not is_valid_ipv4(ip):
            return None
        timestamp = self._build_timestamp(match)
        if timestamp is None:
            return None
        return LogEntry(
            timestamp=timestamp,
            ip=ip,
            username=username,
            event_type=event_type,
            count=count,
        )

    @staticmethod
    def _classify(message: str) -> tuple[EventType, str | None, str] | None:
        failed = FAILED_RE.match(message)
        if failed is not None:
            kind = (
                EventType.FAILED_LOGIN_INVALID_USER
                if failed.group("invalid")
                else EventType.FAILED_LOGIN
            )
            return kind, failed.group("user"), failed.group("ip")
        accepted = ACCEPTED_RE.match(message)
        if accepted is not None:
            return (
                EventType.ACCEPTED_LOGIN,
                accepted.group("user"),
                accepted.group("ip"),
            )
        invalid = INVALID_USER_RE.match(message)
        if invalid is not None:
            return (
                EventType.INVALID_USER_ATTEMPT,
                invalid.group("user"),
                invalid.group("ip"),
            )
        breakin = BREAK_IN_RE.match(message)
        if breakin is not None:
            return EventType.BREAK_IN_WARNING, None, breakin.group("ip")
        return None

    def _build_timestamp(self, match: re.Match) -> datetime | None:
        month = MONTHS.get(match.group("month"))
        if month is None:
            return None
        year = self._year
        if self._last_month is not None and month < self._last_month:
            year += 1
        try:
            timestamp = datetime(
                year,
                month,
                int(match.group("day")),
                int(match.group("hour")),
                int(match.group("minute")),
                int(match.group("second")),
            )
        except ValueError:
            return None
        self._year = year
        self._last_month = month
        return timestamp
