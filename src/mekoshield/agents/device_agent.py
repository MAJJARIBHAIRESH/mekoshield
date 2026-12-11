"""Device Fingerprint & Session Hijack Analyst Agent."""

from __future__ import annotations

from mekoshield.agents.base import BaseSecurityAgent
from mekoshield.data_generator import AccountProfile
from mekoshield.meko_client import ContextHit
from mekoshield.models import RiskSignal, SecurityEvent

_SUSPICIOUS_UA_TOKENS = ("HeadlessChrome", "python-requests", "curl", "TorBrowser")


class DeviceAgent(BaseSecurityAgent):
    agent_id = "device_agent"

    def _evaluate_event(
        self,
        event: SecurityEvent,
        profile: AccountProfile,
        hits: list[ContextHit],
    ) -> tuple[float, list[RiskSignal], str]:
        signals: list[RiskSignal] = []
        score = 0.0
        reasons: list[str] = []

        unknown_device = event.device_id != profile.primary_device_id
        unknown_fp = event.device_fingerprint != profile.primary_fingerprint
        suspicious_ua = any(tok in event.user_agent for tok in _SUSPICIOUS_UA_TOKENS)

        if unknown_device or unknown_fp or suspicious_ua:
            sev = 0.32
            if unknown_device and unknown_fp:
                sev += 0.14
            if suspicious_ua:
                sev += 0.12
            if event.event_type == "device_change":
                sev += 0.06
            sev = min(0.62, sev)
            score = max(score, sev)
            reasons.append(
                f"Untrusted device/UA ({event.device_id}, {event.user_agent.split()[0]})"
            )
            signals.append(
                self._make_signal(
                    event,
                    signal_type="device_fingerprint_drift",
                    severity=sev,
                    summary=(
                        f"Account {event.account_id} used untrusted device {event.device_id} "
                        f"with fingerprint {event.device_fingerprint} and UA {event.user_agent}."
                    ),
                    evidence={
                        "device_id": event.device_id,
                        "fingerprint": event.device_fingerprint,
                        "suspicious_ua": suspicious_ua,
                    },
                )
            )

        cross_agent_hits = [h for h in hits if h.bucket == "memory" and h.agent_id != self.agent_id]
        if cross_agent_hits and score >= 0.30:
            score = min(0.95, score + 0.30)
            reasons.append(f"Meko memory shows prior risk from {cross_agent_hits[0].agent_id}")

        if not reasons:
            reasons.append("Device fingerprint matches trusted baseline")

        return score, signals, "; ".join(reasons)
