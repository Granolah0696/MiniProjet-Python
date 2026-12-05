from dataclasses import dataclass
from datetime import datetime
from enum import Enum, IntEnum


class EventType(Enum):
    FAILED_LOGIN = "auth_failure"
    FAILED_LOGIN_INVALID_USER = "auth_failure_invalid_user"
    ACCEPTED_LOGIN = "auth_success"
    INVALID_USER_ATTEMPT = "invalid_user_attempt"
    BREAK_IN_WARNING = "break_in_warning"


FAILURE_TYPES = frozenset(
    {EventType.FAILED_LOGIN, EventType.FAILED_LOGIN_INVALID_USER}
)


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass(frozen=True, slots=True)
class LogEntry:
    timestamp: datetime
    ip: str
    username: str | None
    event_type: EventType
    count: int = 1

    @property
    def is_failure(self) -> bool:
        return self.event_type in FAILURE_TYPES


@dataclass(frozen=True, slots=True)
class Alert:
    severity: Severity
    rule: str
    ip: str
    event_count: int
    start: datetime
    end: datetime
    description: str

    def to_dict(self) -> dict:
        return {
            "severity": self.severity.name,
            "rule": self.rule,
            "ip": self.ip,
            "event_count": self.event_count,
            "start": self.start.isoformat(),
            "end": self.end.isoformat(),
            "description": self.description,
        }
