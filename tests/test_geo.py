import pandas as pd

from geo import UNKNOWN_COUNTRY, GeoLocator, failures_by_country


class StubReader:
    def __init__(self, records):
        self.records = records
        self.calls = 0

    def get(self, ip):
        self.calls += 1
        value = self.records[ip]
        if isinstance(value, Exception):
            raise value
        return value

    def close(self):
        pass


def make_locator(records):
    locator = GeoLocator.__new__(GeoLocator)
    locator._reader = StubReader(records)
    locator._cache = {}
    return locator


FRANCE = {"country": {"iso_code": "FR", "names": {"fr": "France", "en": "France"}}}
CHINA = {"country": {"iso_code": "CN", "names": {"en": "China"}}}


def test_country_prefers_french_name_and_adds_code():
    assert make_locator({"1.1.1.1": FRANCE}).country("1.1.1.1") == "France (FR)"


def test_country_falls_back_to_english_name():
    assert make_locator({"2.2.2.2": CHINA}).country("2.2.2.2") == "China (CN)"


def test_unknown_when_record_missing_or_invalid():
    locator = make_locator({"3.3.3.3": None, "4.4.4.4": {}, "bad": ValueError("x")})
    assert locator.country("3.3.3.3") == UNKNOWN_COUNTRY
    assert locator.country("4.4.4.4") == UNKNOWN_COUNTRY
    assert locator.country("bad") == UNKNOWN_COUNTRY


def test_registered_country_is_used_when_country_absent():
    record = {"registered_country": {"iso_code": "DE", "names": {"en": "Germany"}}}
    assert make_locator({"5.5.5.5": record}).country("5.5.5.5") == "Germany (DE)"


def test_lookups_are_cached():
    locator = make_locator({"1.1.1.1": FRANCE})
    locator.country("1.1.1.1")
    locator.country("1.1.1.1")
    assert locator._reader.calls == 1


def test_failures_by_country_groups_and_sorts():
    locator = make_locator({"1.1.1.1": FRANCE, "1.1.1.2": FRANCE, "2.2.2.2": CHINA})
    series = pd.Series({"1.1.1.1": 3, "1.1.1.2": 4, "2.2.2.2": 5})
    result = failures_by_country(series, locator)
    assert list(result.index) == ["France (FR)", "China (CN)"]
    assert list(result.values) == [7, 5]
