"""Learned anomaly detection for login behaviour (scikit-learn IsolationForest).

The six rule detectors fire on fixed limits an attacker can stay under. This
module learns what *normal* login traffic looks like on this site and flags a
source address whose recent behaviour is unlike it.

* Unsupervised: no labelled attacks are needed. The model trains on the site's
  own stored events, in 10-minute windows per source IP.
* Training excludes every address that already raised an alert, so it learns
  normal behaviour and not the attacks it should recognise.
* Nothing is saved to disk (no pickle to load); the model is rebuilt at startup
  and then every ``ANOMALY_RETRAIN_MINUTES``.
* Inert until it has ``ANOMALY_MIN_TRAINING_WINDOWS`` windows of history, and
  fail-open: any error means "no verdict", never a failed ingest.
* Explainable: each verdict lists the features that deviate most from the
  training median, in plain words.

scikit-learn is imported lazily so the rest of the app starts without it.
"""
from __future__ import annotations

import logging
import math
import threading
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Sequence

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.alert import Alert
from app.models.auth_event import AuthEvent

logger = logging.getLogger(__name__)

WINDOW_SECONDS = 600
#: Upper bound on rows read for one scoring window (one busy address).
MAX_WINDOW_ROWS = 2000
#: Only unusual *failure* behaviour is of interest: a quiet window or an unusually
#: busy but successful one (a service account) is not a brute-force signal.
MIN_SCORED_FAILURES = 5
MIN_FAILURE_RATE = 0.5
#: A decision value below this is rated "high" instead of "medium".
HIGH_SEVERITY_DECISION = -0.10
#: A feature is reported as a reason when it is this many robust deviations away.
FACTOR_MIN_Z = 3.0
MAX_FACTORS = 3

FEATURES = (
    "failures",
    "failure_rate",
    "distinct_users",
    "distinct_services",
    "events_per_minute",
    "interval_cv",
    "top_user_share",
)
FEATURE_LABELS = {
    "failures": "failed logins",
    "failure_rate": "share of logins that failed",
    "distinct_users": "different usernames",
    "distinct_services": "different services",
    "events_per_minute": "attempts per minute",
    "interval_cv": "timing variation between attempts (low means machine-regular)",
    "top_user_share": "share aimed at one username",
}


def _epoch(value: datetime) -> float:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.timestamp()


def _clean_ip(value: Any) -> str:
    return str(value).split("/")[0]


def window_features(rows: Sequence[Any]) -> dict[str, float] | None:
    """Summarise one address's events in one window. Rows need ``timestamp``,
    ``username``, ``result`` and ``service`` attributes."""
    if not rows:
        return None
    total = len(rows)
    failures = sum(1 for r in rows if r.result == "failure")
    times = sorted(_epoch(r.timestamp) for r in rows)
    span = max(times[-1] - times[0], 60.0)
    gaps = [b - a for a, b in zip(times, times[1:])]
    if len(gaps) >= 2:
        mean = sum(gaps) / len(gaps)
        variance = sum((g - mean) ** 2 for g in gaps) / len(gaps)
        cv = min(math.sqrt(variance) / mean, 5.0) if mean > 0 else 0.0
    else:
        cv = 1.0  # too few gaps to judge; neutral
    users = [r.username for r in rows if r.username]
    top_share = (max(Counter(users).values()) / len(users)) if users else 0.0
    return {
        "failures": float(failures),
        "failure_rate": failures / total,
        "distinct_users": float(len(set(users))),
        "distinct_services": float(len({r.service for r in rows if r.service})),
        "events_per_minute": total / (span / 60.0),
        "interval_cv": cv,
        "top_user_share": top_share,
    }


def _vector(features: dict[str, float]) -> list[float]:
    # Counts are log-scaled so one huge value does not dominate the tree splits.
    out = []
    for name in FEATURES:
        value = features[name]
        out.append(math.log1p(value) if name in ("failures", "distinct_users", "distinct_services", "events_per_minute") else value)
    return out


@dataclass(frozen=True)
class _Model:
    forest: Any
    median: dict[str, float]
    scale: dict[str, float]
    windows: int
    trained_at: datetime


@dataclass(frozen=True)
class Verdict:
    decision: float
    features: dict[str, float]
    factors: list[dict[str, Any]]
    windows: int
    trained_at: datetime
    severity: str
    confidence: int


def _median(values: list[float]) -> float:
    ordered = sorted(values)
    mid = len(ordered) // 2
    return ordered[mid] if len(ordered) % 2 else (ordered[mid - 1] + ordered[mid]) / 2


class AnomalyDetector:
    def __init__(self) -> None:
        self._model: _Model | None = None
        self._lock = threading.Lock()

    # ---- training ----------------------------------------------------
    def train(self, windows: Sequence[dict[str, float]], sensitivity: float, min_windows: int) -> bool:
        """Fit and swap in a new model. Returns False when there is too little data."""
        if len(windows) < min_windows:
            logger.info("anomaly model not trained: %d windows, need %d", len(windows), min_windows)
            return False
        import numpy as np
        from sklearn.ensemble import IsolationForest

        matrix = np.array([_vector(w) for w in windows], dtype=float)
        forest = IsolationForest(
            n_estimators=100, contamination=sensitivity, random_state=42, n_jobs=1
        ).fit(matrix)
        median, scale = {}, {}
        for name in FEATURES:
            column = [w[name] for w in windows]
            mid = _median(column)
            mad = _median([abs(v - mid) for v in column]) * 1.4826
            if mad <= 1e-9:  # constant-ish column: fall back to the spread, then to 1
                mean = sum(column) / len(column)
                mad = math.sqrt(sum((v - mean) ** 2 for v in column) / len(column)) or 1.0
            median[name], scale[name] = mid, mad
        model = _Model(forest, median, scale, len(windows), datetime.now(timezone.utc))
        with self._lock:
            self._model = model
        logger.info("anomaly model trained on %d windows", len(windows))
        return True

    # ---- scoring -----------------------------------------------------
    @property
    def ready(self) -> bool:
        return self._model is not None

    def status(self) -> dict[str, Any]:
        model = self._model
        return {
            "ready": model is not None,
            "windows": model.windows if model else 0,
            "trained_at": model.trained_at.isoformat() if model else None,
        }

    def reset(self) -> None:
        with self._lock:
            self._model = None

    def assess(self, rows: Sequence[Any]) -> Verdict | None:
        model = self._model
        if model is None:
            return None
        features = window_features(rows)
        if features is None:
            return None
        if features["failures"] < MIN_SCORED_FAILURES or features["failure_rate"] < MIN_FAILURE_RATE:
            return None
        import numpy as np

        decision = float(model.forest.decision_function(np.array([_vector(features)], dtype=float))[0])
        if decision >= 0:
            return None
        return Verdict(
            decision=decision,
            features=features,
            factors=self._factors(model, features),
            windows=model.windows,
            trained_at=model.trained_at,
            severity="high" if decision < HIGH_SEVERITY_DECISION else "medium",
            confidence=50 + min(35, int(-decision * 200)),
        )

    @staticmethod
    def _factors(model: _Model, features: dict[str, float]) -> list[dict[str, Any]]:
        scored = []
        for name in FEATURES:
            z = (features[name] - model.median[name]) / model.scale[name]
            if abs(z) >= FACTOR_MIN_Z:
                scored.append((abs(z), name, z))
        scored.sort(reverse=True)
        return [
            {
                "feature": name,
                "label": FEATURE_LABELS[name],
                "value": round(features[name], 2),
                "typical": round(model.median[name], 2),
                "direction": "higher" if z > 0 else "lower",
            }
            for _, name, z in scored[:MAX_FACTORS]
        ]


detector = AnomalyDetector()


def describe(verdict: Verdict) -> str:
    """One plain sentence for the alert description."""
    if not verdict.factors:
        return "Login behaviour from this address is unlike the normal traffic the model learned."
    parts = [
        f"{f['label']}: {f['value']:g} ({f['direction']} than the typical {f['typical']:g})"
        for f in verdict.factors
    ]
    return "Behaviour unlike normal traffic. " + "; ".join(parts) + "."


# ---- building training data ------------------------------------------
def build_training_windows(
    db: Session,
    *,
    days: int,
    max_events: int,
    max_windows: int,
    now: datetime | None = None,
) -> list[dict[str, float]]:
    """Per-address 10-minute windows from stored events, minus addresses that
    already raised an alert."""
    now = now or datetime.now(timezone.utc)
    since = now - timedelta(days=days)
    alerted = {
        _clean_ip(ip)
        for ip in db.scalars(
            select(Alert.source_ip).where(Alert.created_at >= since, Alert.source_ip.is_not(None)).distinct()
        )
    }
    statement = (
        select(
            AuthEvent.timestamp, AuthEvent.source_ip, AuthEvent.username, AuthEvent.result, AuthEvent.service
        )
        .where(AuthEvent.timestamp >= since)
        .order_by(AuthEvent.timestamp.desc())
        .limit(max_events)
        .execution_options(yield_per=5000)
    )
    buckets: dict[tuple[str, int], list[Any]] = defaultdict(list)
    for row in db.execute(statement):
        ip = _clean_ip(row.source_ip)
        if ip in alerted:
            continue
        buckets[(ip, int(_epoch(row.timestamp) // WINDOW_SECONDS))].append(row)
    windows = [f for rows in buckets.values() if (f := window_features(rows)) is not None]
    if len(windows) > max_windows:
        step = len(windows) / max_windows
        windows = [windows[int(i * step)] for i in range(max_windows)]
    return windows


def train_from_db(db: Session) -> bool:
    windows = build_training_windows(
        db,
        days=settings.anomaly_training_days,
        max_events=settings.anomaly_max_training_events,
        max_windows=settings.anomaly_max_training_windows,
    )
    return detector.train(windows, settings.anomaly_sensitivity, settings.anomaly_min_training_windows)


def retrain_once() -> bool:
    """One training pass with its own session. Never raises."""
    from app.db.database import SessionLocal

    db = SessionLocal()
    try:
        return train_from_db(db)
    except ImportError:
        logger.warning("scikit-learn is not installed; anomaly detection stays off")
        return False
    except Exception:  # noqa: BLE001 - training must never take the app down
        logger.exception("anomaly model training failed")
        return False
    finally:
        db.close()


async def retrain_loop(first_delay_seconds: float = 30.0) -> None:
    import asyncio

    await asyncio.sleep(first_delay_seconds)
    while True:
        await asyncio.to_thread(retrain_once)
        await asyncio.sleep(settings.anomaly_retrain_minutes * 60)


def recent_rows(db: Session, source_ip: str, until: datetime) -> Iterable[Any]:
    start = until - timedelta(seconds=WINDOW_SECONDS)
    return db.execute(
        select(AuthEvent.timestamp, AuthEvent.username, AuthEvent.result, AuthEvent.service)
        .where(AuthEvent.source_ip == source_ip, AuthEvent.timestamp >= start, AuthEvent.timestamp <= until)
        .order_by(AuthEvent.timestamp.desc())
        .limit(MAX_WINDOW_ROWS)
    ).all()
