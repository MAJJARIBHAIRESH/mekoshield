"""Identity & Authentication Sentinel Agent."""

from __future__ import annotations

from mekoshield.agents.base import BaseSecurityAgent
from mekoshield.data_generator import AccountProfile
from mekoshield.meko_client import ContextHit
from mekoshield.models import RiskSignal, SecurityEvent


class IdentityAgent(BaseSecurityAgent):
    agent_id = "identity_agent"

    def _evaluate_event(
        self,
        event: SecurityEvent,
        profile: AccountProfile,
        hits: list[ContextHit],
    ) -> tuple[float, list[RiskSignal], str]:
        signals: list[RiskSignal] = []
        score = 0.0
        reasons: list[str] = []

        foreign_geo = event.country != profile.home_country
        is_auth_or_reset = event.event_type in {"login", "password_reset", "mfa_reset"}

        if foreign_geo and is_auth_or_reset:
            sev = 0.42 if not event.success else 0.48
            if event.event_type in {"password_reset", "mfa_reset"}:
                sev = 0.56
            score = max(score, sev)
            reasons.append(
                f"Foreign {event.event_type} from {event.country}/{event.city} (home={profile.home_country})"
            )
            signals.append(
                self._make_signal(
                    event,
                    signal_type="foreign_auth_anomaly",
                    severity=sev,
                    summary=(
                        f"Account {event.account_id} had {event.event_type} from foreign geo "
                        f"{event.country} ({event.ip_address}) vs home {profile.home_country}."
                    ),
                    evidence={"country": event.country, "ip": event.ip_address, "event_type": event.event_type},
                )
            )
        elif event.event_type in {"password_reset", "mfa_reset"}:
            # Benign reset from home geo/device gets low baseline score
            score = 0.14
            reasons.append(f"Home-geo {event.event_type} within expected baseline")

        # Cross-agent collective memory boost from Meko hits
        cross_agent_hits = [h for h in hits if h.bucket == "memory" and h.agent_id != self.agent_id]
        kb_hits = [h for h in hits if h.bucket == "knowledge_base"]
        if cross_agent_hits and score >= 0.35:
            score = min(0.96, score + 0.28)
            reasons.append(f"Correlated with {len(cross_agent_hits)} prior cross-agent Meko memories")
        if kb_hits and score >= 0.35:
            score = min(0.98, score + 0.12)
            reasons.append(f"Matched {len(kb_hits)} promoted ATO playbook patterns")

        if not reasons:
            reasons.append("Identity telemetry nominal")

        return score, signals, "; ".join(reasons)
