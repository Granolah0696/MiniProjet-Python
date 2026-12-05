from datetime import timedelta

from detectors import BruteForceDetector
from engine import DetectionEngine
from follow import LiveMonitor, follow_batches
from log_parser import LogParser
from report import Settings, run_follow

LINE = "Dec 10 08:00:{s:02d} LabSZ sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2\n"


class Script:
    def __init__(self, path, steps):
        self.path = path
        self.steps = list(steps)
        self.done = False

    def sleep(self, seconds):
        if not self.steps:
            self.done = True
            return
        action = self.steps.pop(0)
        action(self.path)

    def stopped(self):
        return self.done


def append(text):
    def action(path):
        with path.open("a", encoding="utf-8") as handle:
            handle.write(text)

    return action


def collect(path, steps, from_start=False):
    script = Script(path, steps)
    lines = []
    for batch in follow_batches(
        path, 0.0, from_start, script.stopped, script.sleep
    ):
        lines.extend(batch)
    return lines


def test_only_new_lines_are_returned_by_default(tmp_path):
    log = tmp_path / "a.log"
    log.write_text(LINE.format(s=0), encoding="utf-8")
    lines = collect(log, [append(LINE.format(s=1))])
    assert lines == [LINE.format(s=1)]


def test_from_start_returns_existing_lines_first(tmp_path):
    log = tmp_path / "a.log"
    log.write_text(LINE.format(s=0), encoding="utf-8")
    lines = collect(log, [append(LINE.format(s=1))], from_start=True)
    assert lines == [LINE.format(s=0), LINE.format(s=1)]


def test_partial_line_is_held_until_complete(tmp_path):
    log = tmp_path / "a.log"
    log.write_text("", encoding="utf-8")
    full = LINE.format(s=5)
    lines = collect(log, [append(full[:30]), append(full[30:])])
    assert lines == [full]


def test_truncated_file_is_read_from_the_start_again(tmp_path):
    log = tmp_path / "a.log"
    log.write_text(LINE.format(s=0) * 3, encoding="utf-8")

    def rotate(path):
        path.write_text(LINE.format(s=9), encoding="utf-8")

    lines = collect(log, [append(""), rotate], from_start=True)
    assert lines[-1] == LINE.format(s=9)
    assert len(lines) == 4


def make_monitor(retention=60):
    engine = DetectionEngine([BruteForceDetector(3, timedelta(minutes=10))])
    return LiveMonitor(LogParser(), engine, timedelta(minutes=retention))


def test_monitor_reports_alert_once(tmp_path):
    monitor = make_monitor()
    assert monitor.feed([LINE.format(s=0), LINE.format(s=1)]) == []
    first = monitor.feed([LINE.format(s=2)])
    assert len(first) == 1
    assert monitor.feed([LINE.format(s=3)]) == []


def test_monitor_ignores_unparseable_lines():
    monitor = make_monitor()
    assert monitor.feed(["garbage\n", "\n"]) == []
    assert monitor.parser.lines_ignored == 2


def test_monitor_drops_entries_beyond_retention():
    monitor = make_monitor(retention=1)
    monitor.feed([LINE.format(s=0), LINE.format(s=1)])
    late = "Dec 10 09:00:00 LabSZ sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2\n"
    monitor.feed([late])
    assert len(monitor._buffer) == 1


def test_run_follow_emits_alert_lines(tmp_path):
    log = tmp_path / "a.log"
    log.write_text("", encoding="utf-8")
    settings = Settings(log, tmp_path, 3, 10, 5, 3, 2015)
    script = Script(log, [append("".join(LINE.format(s=i) for i in range(3)))])
    messages = []
    emitted = run_follow(
        settings,
        0.0,
        60,
        False,
        emit=messages.append,
        should_stop=script.stopped,
        sleep=script.sleep,
    )
    assert emitted == 1
    assert "BRUTE_FORCE" in messages[0]
    assert "1.2.3.4" in messages[0]
