"""Internal behavioral reputation (Phase 7, sections 7.8-7.9).

Builds a deterministic behavioural profile for a source IP from the
existing authentication events, alerts and attack sessions, and maps it
to an internal reputation score 0-100 with an explicit level.
"""

from datetime import datetime, timezone

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app.intelligence.config import reputation_level_for_score
from app.intelligence.schemas import ReputationResult
from app.models.alert import Alert
from app.models.attack_session import AttackSession
from app.models.auth_event import AuthEvent


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


class ReputationService:

    def __init__(self, db: Session):
        self.db = db

    def _event_stats(self, source_ip: str):
        """One aggregate row for every event of an IP.

        A busy attacker can own hundreds of thousands of events, so counting
        them in Python (loading each row as an object) made the cost of one
        alert grow with the attacker's whole history. The database counts them
        instead and returns a single row, whatever the volume.
        """
        statement = select(
            func.count(AuthEvent.id),
            func.coalesce(func.sum(case((AuthEvent.result == "failure", 1), else_=0)), 0),
            func.coalesce(func.sum(case((AuthEvent.result == "success", 1), else_=0)), 0),
            # NULL is ignored by COUNT(DISTINCT); empty strings are excluded to
            # match the old "if e.username" check.
            func.count(func.distinct(case((AuthEvent.username != "", AuthEvent.username)))),
            func.count(func.distinct(case((AuthEvent.service != "", AuthEvent.service)))),
            func.min(AuthEvent.timestamp),
            func.max(AuthEvent.timestamp),
        ).where(AuthEvent.source_ip == source_ip)
        return self.db.execute(statement).one()

    def _alert_count(self, source_ip: str) -> int:
        statement = select(func.count(Alert.id)).where(Alert.source_ip == source_ip)
        return int(self.db.scalar(statement) or 0)

    def _sessions_for(self, source_ip: str) -> list[AttackSession]:
        sessions = list(
            self.db.scalars(
                select(AttackSession).where(AttackSession.status == "active"),
            )
        )
        return [s for s in sessions if source_ip in (s.source_ips or [])]

    def build_profile(self, source_ip: str) -> dict:
        """Behavioural profile of a source IP (section 7.9)."""
        total, failures, successes, usernames, services, first, last = self._event_stats(
            source_ip
        )
        sessions = self._sessions_for(source_ip)

        total = int(total or 0)
        failures = int(failures or 0)
        failure_rate = (failures / total) if total else None

        return {
            "source_ip": source_ip,
            "failure_rate": failure_rate,
            "failure_count": failures,
            "success_count": int(successes or 0),
            "unique_usernames": int(usernames or 0),
            "unique_services": int(services or 0),
            "attack_sessions": len(sessions),
            "alert_count": self._alert_count(source_ip),
            "first_seen": _aware(first),
            "last_seen": _aware(last),
        }

    def reputation_score(self, profile: dict) -> int:
        """Deterministic internal-reputation score (0-100).

        Time-independent on purpose (Part 14): the score is a pure function
        of stored historical behaviour (failures, successes, usernames,
        services, alerts, attack sessions) so it is fully reproducible and
        never flaky.
        """
        score = 0

        score += min(20, profile["alert_count"] * 4)
        score += min(20, profile["attack_sessions"] * 5)
        score += min(10, profile["unique_usernames"] * 2)
        score += min(10, profile["unique_services"] * 3)

        failure_rate = profile.get("failure_rate")
        if failure_rate is not None:
            score += round(min(20, failure_rate * 20))

        return max(0, min(100, score))

    def get_reputation(self, source_ip: str) -> ReputationResult:
        profile = self.build_profile(source_ip)
        score = self.reputation_score(profile)

        return ReputationResult(
            source_ip=source_ip,
            internal_reputation_score=score,
            internal_reputation_level=reputation_level_for_score(score),
            failure_rate=profile["failure_rate"],
            unique_usernames=profile["unique_usernames"],
            unique_services=profile["unique_services"],
            attack_sessions=profile["attack_sessions"],
            alert_count=profile["alert_count"],
            first_seen=profile["first_seen"],
            last_seen=profile["last_seen"],
        )