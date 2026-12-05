from datetime import datetime

import pytest

from log_parser import LogParser
from models import EventType

FAILED_VALID = (
    "Dec 10 06:55:48 LabSZ sshd[24200]: Failed password for root "
    "from 173.234.31.186 port 38926 ssh2"
)
FAILED_INVALID = (
    "Dec 10 06:55:46 LabSZ sshd[24200]: Failed password for invalid user webmaster "
    "from 173.234.31.186 port 38926 ssh2"
)
ACCEPTED = (
    "Dec 10 09:32:20 LabSZ sshd[24680]: Accepted password for fztu "
    "from 119.137.62.142 port 49116 ssh2"
)
INVALID_ATTEMPT = "Dec 10 06:55:46 LabSZ sshd[24200]: Invalid user webmaster from 173.234.31.186"
BREAK_IN = (
    "Dec 10 06:55:46 LabSZ sshd[24200]: reverse mapping checking getaddrinfo for "
    "ns.example.com [173.234.31.186] failed - POSSIBLE BREAK-IN ATTEMPT!"
)
REPEATED = (
    "Dec 10 07:13:56 LabSZ sshd[24227]: message repeated 5 times: "
    "[ Failed password for root from 5.36.59.76 port 42393 ssh2]"
)
IRRELEVANT = "Dec 10 06:55:46 LabSZ sshd[24200]: Received disconnect from 1.2.3.4: 11: Bye Bye [preauth]"


@pytest.fixture
def parser():
    return LogParser(year=2015)


def test_failed_password_valid_user(parser):
    entry = parser.parse_line(FAILED_VALID)
    assert entry.event_type is EventType.FAILED_LOGIN
    assert entry.username == "root"
    assert entry.ip == "173.234.31.186"
    assert entry.timestamp == datetime(2015, 12, 10, 6, 55, 48)
    assert entry.count == 1


def test_failed_password_invalid_user(parser):
    entry = parser.parse_line(FAILED_INVALID)
    assert entry.event_type is EventType.FAILED_LOGIN_INVALID_USER
    assert entry.username == "webmaster"


def test_accepted_password(parser):
    entry = parser.parse_line(ACCEPTED)
    assert entry.event_type is EventType.ACCEPTED_LOGIN
    assert entry.username == "fztu"
    assert entry.ip == "119.137.62.142"


def test_invalid_user_attempt(parser):
    entry = parser.parse_line(INVALID_ATTEMPT)
    assert entry.event_type is EventType.INVALID_USER_ATTEMPT
    assert entry.username == "webmaster"


def test_break_in_warning(parser):
    entry = parser.parse_line(BREAK_IN)
    assert entry.event_type is EventType.BREAK_IN_WARNING
    assert entry.username is None
    assert entry.ip == "173.234.31.186"


def test_repeated_message_carries_count(parser):
    entry = parser.parse_line(REPEATED)
    assert entry.event_type is EventType.FAILED_LOGIN
    assert entry.count == 5


def test_single_digit_day_with_padding(parser):
    line = "Dec  9 06:55:48 LabSZ sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2"
    assert parser.parse_line(line).timestamp == datetime(2015, 12, 9, 6, 55, 48)


@pytest.mark.parametrize(
    "line",
    [
        "",
        "not a log line at all",
        "Dec 10 06:55:46 LabSZ sshd[24200]: Failed password for root from",
        "Dec 10 06:55:46 LabSZ sshd[24200]: Failed password for root from 999.1.1.1 port 22 ssh2",
        "Foo 10 06:55:46 LabSZ sshd[24200]: Failed password for root from 1.2.3.4 port 22 ssh2",
        "Feb 30 06:55:46 LabSZ sshd[24200]: Failed password for root from 1.2.3.4 port 22 ssh2",
        IRRELEVANT,
    ],
)
def test_malformed_or_irrelevant_line_returns_none(parser, line):
    assert parser.parse_line(line) is None


def test_year_rolls_over_after_december(parser):
    december = "Dec 31 23:59:59 LabSZ sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2"
    january = "Jan  1 00:00:01 LabSZ sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2"
    first = parser.parse_line(december)
    second = parser.parse_line(january)
    assert first.timestamp == datetime(2015, 12, 31, 23, 59, 59)
    assert second.timestamp == datetime(2016, 1, 1, 0, 0, 1)


def test_counters_after_parsing_file(tmp_path, parser):
    log = tmp_path / "sample.log"
    lines = [FAILED_VALID, FAILED_INVALID, ACCEPTED, IRRELEVANT, "garbage", ""]
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    entries = list(parser.parse(log))
    assert len(entries) == 3
    assert parser.lines_read == 6
    assert parser.lines_recognized == 3
    assert parser.lines_ignored == 3
    assert parser.lines_read == parser.lines_recognized + parser.lines_ignored
    assert parser.event_counts[EventType.FAILED_LOGIN] == 1
    assert parser.event_counts[EventType.ACCEPTED_LOGIN] == 1


def test_parse_survives_undecodable_bytes(tmp_path, parser):
    log = tmp_path / "binary.log"
    log.write_bytes(b"\xff\xfe\x00broken\n" + FAILED_VALID.encode("utf-8") + b"\n")
    entries = list(parser.parse(log))
    assert len(entries) == 1
    assert parser.lines_ignored == 1
