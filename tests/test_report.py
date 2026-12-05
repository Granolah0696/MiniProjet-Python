import hashlib
import json

import pytest

from integrity import sha256_file
from report import main, positive_int

SAMPLE = "\n".join(
    [
        "Dec 10 06:55:46 LabSZ sshd[1]: Invalid user admin from 1.2.3.4",
        "Dec 10 06:55:47 LabSZ sshd[1]: Failed password for invalid user admin from 1.2.3.4 port 22 ssh2",
        "Dec 10 06:55:48 LabSZ sshd[1]: Failed password for invalid user guest from 1.2.3.4 port 22 ssh2",
        "Dec 10 06:55:49 LabSZ sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2",
        "Dec 10 06:55:50 LabSZ sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2",
        "Dec 10 06:55:51 LabSZ sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2",
        "Dec 10 06:56:00 LabSZ sshd[1]: Accepted password for bob from 1.2.3.4 port 22 ssh2",
        "Dec 10 07:00:00 LabSZ sshd[2]: Received disconnect from 5.6.7.8: 11: Bye Bye [preauth]",
        "",
    ]
)


def test_sha256_matches_known_value(tmp_path):
    target = tmp_path / "abc.txt"
    target.write_bytes(b"abc")
    expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert sha256_file(target) == expected


def test_sha256_is_independent_of_block_size(tmp_path):
    target = tmp_path / "data.bin"
    target.write_bytes(b"x" * 100000)
    expected = hashlib.sha256(b"x" * 100000).hexdigest()
    assert sha256_file(target, block_size=7) == expected
    assert sha256_file(target) == expected


def test_end_to_end_report(tmp_path):
    log = tmp_path / "sample.log"
    log.write_text(SAMPLE, encoding="utf-8")
    out = tmp_path / "out"
    code = main(["--log", str(log), "--output", str(out), "--threshold", "5", "--users", "3"])
    assert code == 0
    report = (out / "rapport.md").read_text(encoding="utf-8")
    assert sha256_file(log) in report
    assert "POSSIBLE_COMPROMISE" in report
    assert "BRUTE_FORCE" in report
    for name in ("top_ips.png", "hourly_distribution.png", "top_users.png"):
        assert (out / name).stat().st_size > 0
    payload = json.loads((out / "alerts.json").read_text(encoding="utf-8"))
    assert payload["sha256"] == sha256_file(log)
    assert payload["alerts"][0]["severity"] == "CRITICAL"


def test_missing_log_file_is_rejected(tmp_path):
    with pytest.raises(SystemExit):
        main(["--log", str(tmp_path / "absent.log")])


@pytest.mark.parametrize("value", ["0", "-3", "abc", "1.5"])
def test_positive_int_rejects_bad_values(value):
    with pytest.raises(Exception):
        positive_int(value)


def test_bad_year_is_rejected(tmp_path):
    log = tmp_path / "sample.log"
    log.write_text(SAMPLE, encoding="utf-8")
    with pytest.raises(SystemExit):
        main(["--log", str(log), "--year", "3000"])
