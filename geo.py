from pathlib import Path

import maxminddb
import pandas as pd

UNKNOWN_COUNTRY = "Inconnu"
ATTRIBUTION = (
    "Ce produit inclut des données GeoLite2 créées par MaxMind, "
    "disponibles sur https://www.maxmind.com."
)


class GeoLocator:
    def __init__(self, database_path: Path) -> None:
        self._reader = maxminddb.open_database(str(database_path))
        self._cache: dict[str, str] = {}

    def __enter__(self) -> "GeoLocator":
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()

    def close(self) -> None:
        self._reader.close()

    def country(self, ip: str) -> str:
        cached = self._cache.get(ip)
        if cached is not None:
            return cached
        label = self._lookup(ip)
        self._cache[ip] = label
        return label

    def _lookup(self, ip: str) -> str:
        try:
            record = self._reader.get(ip)
        except ValueError:
            return UNKNOWN_COUNTRY
        if not record:
            return UNKNOWN_COUNTRY
        country = record.get("country") or record.get("registered_country")
        if not country:
            return UNKNOWN_COUNTRY
        names = country.get("names", {})
        name = names.get("fr") or names.get("en")
        code = country.get("iso_code")
        if name and code:
            return f"{name} ({code})"
        return name or code or UNKNOWN_COUNTRY


def failures_by_country(ip_failures: pd.Series, locator: GeoLocator) -> pd.Series:
    countries = pd.Series(
        [locator.country(ip) for ip in ip_failures.index], index=ip_failures.index
    )
    grouped = ip_failures.groupby(countries).sum()
    return grouped.sort_values(ascending=False, kind="stable")
