from collections.abc import Sequence
from dataclasses import dataclass

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from detectors import Detector
from models import Alert, LogEntry, Severity

FEATURES = [
    "failures",
    "distinct_users",
    "invalid_ratio",
    "duration_seconds",
    "rate_per_minute",
]
RULE_NAMES = frozenset({"BRUTE_FORCE", "USER_ENUMERATION", "POSSIBLE_COMPROMISE"})
RANDOM_SEED = 42
N_ESTIMATORS = 200


def _decimal(value: float, digits: int) -> str:
    return f"{value:.{digits}f}".replace(".", ",")


def build_features(entries: Sequence[LogEntry]) -> pd.DataFrame:
    stats: dict[str, dict] = {}
    for entry in entries:
        if not entry.is_failure:
            continue
        item = stats.setdefault(
            entry.ip,
            {
                "failures": 0,
                "invalid": 0,
                "users": set(),
                "first": entry.timestamp,
                "last": entry.timestamp,
            },
        )
        item["failures"] += entry.count
        if entry.event_type.name == "FAILED_LOGIN_INVALID_USER":
            item["invalid"] += entry.count
        if entry.username is not None:
            item["users"].add(entry.username)
        item["first"] = min(item["first"], entry.timestamp)
        item["last"] = max(item["last"], entry.timestamp)
    rows = {}
    for ip, item in stats.items():
        duration = (item["last"] - item["first"]).total_seconds()
        rows[ip] = {
            "failures": item["failures"],
            "distinct_users": len(item["users"]),
            "invalid_ratio": item["invalid"] / item["failures"],
            "duration_seconds": duration,
            "rate_per_minute": item["failures"] / max(duration / 60.0, 1.0),
            "first": item["first"],
            "last": item["last"],
        }
    frame = pd.DataFrame.from_dict(rows, orient="index")
    if frame.empty:
        frame = pd.DataFrame(columns=FEATURES + ["first", "last"])
    return frame


class IsolationForestDetector(Detector):
    rule_name = "ANOMALY_ISOLATION_FOREST"

    def __init__(self, contamination: float = 0.1, min_ips: int = 10) -> None:
        if not 0.0 < contamination <= 0.5:
            raise ValueError("contamination must be in (0, 0.5]")
        if min_ips < 2:
            raise ValueError("min_ips must be at least 2")
        self.contamination = contamination
        self.min_ips = min_ips
        self.scores: pd.Series = pd.Series(dtype="float64")

    def detect(self, entries: Sequence[LogEntry]) -> list[Alert]:
        features = build_features(entries)
        self.scores = pd.Series(dtype="float64")
        if len(features) < self.min_ips:
            return []
        matrix = np.log1p(features[FEATURES].to_numpy(dtype="float64"))
        model = IsolationForest(
            n_estimators=N_ESTIMATORS,
            contamination=self.contamination,
            random_state=RANDOM_SEED,
        )
        labels = model.fit_predict(matrix)
        self.scores = pd.Series(-model.score_samples(matrix), index=features.index)
        alerts = []
        for ip, label in zip(features.index, labels):
            if label != -1:
                continue
            row = features.loc[ip]
            alerts.append(
                Alert(
                    severity=Severity.MEDIUM,
                    rule=self.rule_name,
                    ip=str(ip),
                    event_count=int(row["failures"]),
                    start=row["first"].to_pydatetime()
                    if hasattr(row["first"], "to_pydatetime")
                    else row["first"],
                    end=row["last"].to_pydatetime()
                    if hasattr(row["last"], "to_pydatetime")
                    else row["last"],
                    description=(
                        f"profil atypique (score {_decimal(self.scores[ip], 3)}) : "
                        f"{int(row['failures'])} échecs, "
                        f"{int(row['distinct_users'])} noms d'utilisateur, "
                        f"{_decimal(row['rate_per_minute'], 1)} échecs par minute"
                    ),
                )
            )
        return alerts


@dataclass(frozen=True)
class Comparison:
    total_ips: int
    rule_ips: frozenset
    ml_ips: frozenset
    both: frozenset
    only_rules: frozenset
    only_ml: frozenset
    precision: float
    recall: float
    jaccard: float
    top_k: int
    top_k_overlap: int


def compare(
    rule_alerts: Sequence[Alert],
    ml_alerts: Sequence[Alert],
    scores: pd.Series,
) -> Comparison:
    rule_ips = frozenset(a.ip for a in rule_alerts if a.rule in RULE_NAMES)
    ml_ips = frozenset(a.ip for a in ml_alerts)
    both = rule_ips & ml_ips
    union = rule_ips | ml_ips
    k = len(rule_ips)
    ranked = scores.sort_values(ascending=False, kind="stable").head(k)
    top_k_overlap = len(rule_ips & set(ranked.index))
    return Comparison(
        total_ips=int(scores.shape[0]),
        rule_ips=rule_ips,
        ml_ips=ml_ips,
        both=both,
        only_rules=rule_ips - ml_ips,
        only_ml=ml_ips - rule_ips,
        precision=len(both) / len(ml_ips) if ml_ips else 0.0,
        recall=len(both) / len(rule_ips) if rule_ips else 0.0,
        jaccard=len(both) / len(union) if union else 0.0,
        top_k=k,
        top_k_overlap=top_k_overlap,
    )
