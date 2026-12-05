from collections.abc import Iterable, Sequence

from detectors import Detector
from models import Alert, LogEntry


class DetectionEngine:
    def __init__(self, detectors: Sequence[Detector]) -> None:
        self.detectors = list(detectors)

    def run(self, entries: Iterable[LogEntry]) -> list[Alert]:
        materialized = list(entries)
        alerts: list[Alert] = []
        for detector in self.detectors:
            alerts.extend(detector.detect(materialized))
        alerts.sort(key=lambda alert: (-int(alert.severity), alert.start, alert.ip))
        return alerts
