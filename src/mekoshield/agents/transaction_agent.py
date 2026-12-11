"""Transaction Velocity & Drain Guard Agent."""

from __future__ import annotations

from mekoshield.agents.base import BaseSecurityAgent
from mekoshield.data_generator import AccountProfile
from mekoshield.meko_client import ContextHit
from mekoshield.models import RiskSignal, SecurityEvent


class TransactionAgent(BaseSecurityAgent):
    agent_id = "transaction_agent"

    def _evaluate_event(
        self,
        event: SecurityEvent,
        profile: AccountProfile,
        hits: list[ContextHit],
    ) -> tuple[float, list[RiskSignal], str]:
        if event.event_type != "transaction":
            return 0.0, [], "Non-transactional event"

        signals: list[RiskSignal] = []
        score = 0.0
        reasons: list[str] = []

        ratio = event.amount_usd / max(1.0, profile.typical_amount_usd)
        is_mule_or_new = event.recipient_account.startswith("mule_")

        if ratio >= 5.0 or (ratio >= 2.0 and is_mule_or_new):
            sev = 0.55 if ratio >= 10.0 else 0.38
            if is_mule_or_new:
                sev += 0.12
            score = min(0.75, sev)
            reasons.append(
                f"Transfer ${event.amount_usd:.2f} ({ratio:.1f}x baseline) to {event.recipient_account}"
            )
            signals.append(
                self._make_signal(
                    event,
                    signal_type="anomalous_transfer_velocity",
                    severity=score,
                    summary=(
                        f"Account {event.account_id} initiated ${event.amount_usd:.2f} transfer "
                        f"({ratio:.1f}x typical) to {event.recipient_account}."
                    ),
                    evidence={"amount_usd": event.amount_usd, "ratio": round(ratio, 2)},
                )
            )

        cross_agent_hits = [h for h in hits if h.bucket == "memory" and h.agent_id != self.agent_id]
        if cross_agent_hits and (score >= 0.30 or event.country != profile.home_country):
            score = min(0.99, max(score, 0.45) + 0.35)
            reasons.append(f"Preceded by {len(cross_agent_hits)} cross-agent ATO signals in Meko")

        if not reasons:
            reasons.append("Transaction within normal behavioral envelope")

        return score, signals, "; ".join(reasons)
