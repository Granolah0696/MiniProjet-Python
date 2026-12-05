import time
from collections import deque
from collections.abc import Callable, Iterator, Sequence
from datetime import timedelta
from pathlib import Path

from engine import DetectionEngine
from log_parser import LogParser
from models import Alert, LogEntry


def follow_batches(
    path: Path,
    poll_interval: float = 1.0,
    from_start: bool = False,
    should_stop: Callable[[], bool] = lambda: False,
    sleep: Callable[[float], None] = time.sleep,
) -> Iterator[list[str]]:
    handle = Path(path).open(encoding="utf-8", errors="replace")
    try:
        if not from_start:
            handle.seek(0, 2)
        pending = ""
        while not should_stop():
            batch: list[str] = []
            while True:
                line = handle.readline()
                if not line:
                    break
                if not line.endswith("\n"):
                    pending += line
                    break
                batch.append(pending + line)
                pending = ""
            if batch:
                yield batch
                continue
            position = handle.tell()
            if Path(path).stat().st_size < position:
                handle.seek(0)
                pending = ""
                continue
            sleep(poll_interval)
    finally:
        handle.close()


class LiveMonitor:
    def __init__(
        self,
        parser: LogParser,
        engine: DetectionEngine,
        retention: timedelta = timedelta(minutes=60),
    ) -> None:
        self.parser = parser
        self.engine = engine
        self.retention = retention
        self._buffer: deque[LogEntry] = deque()
        self._reported: dict[tuple, int] = {}

    def feed(self, lines: Sequence[str]) -> list[Alert]:
        added = False
        for line in lines:
            entry = self.parser.process_line(line)
            if entry is not None:
                self._buffer.append(entry)
                added = True
        if not added:
            return []
        newest = self._buffer[-1].timestamp
        while self._buffer and newest - self._buffer[0].timestamp > self.retention:
            self._buffer.popleft()
        fresh = []
        for alert in self.engine.run(list(self._buffer)):
            key = (alert.rule, alert.ip, alert.start)
            previous = self._reported.get(key)
            if previous is None or int(alert.severity) > previous:
                self._reported[key] = int(alert.severity)
                fresh.append(alert)
        return fresh
