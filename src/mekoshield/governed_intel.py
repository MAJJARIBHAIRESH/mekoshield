"""Two-Datapack Governed Collective Intelligence (Raw Signals vs Confirmed Fraud)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any
import uuid


@dataclass
class GovernedMemory:
    memory_id: str
    datapack: str  # "mekoshield-raw-signals" | "mekoshield-confirmed-intel"
    account_id: str
    entity_keys: list[str]  # device_id, device_fingerprint, ip_address
    signal_type: str
    summary: str
    confidence: float
    evidence_refs: list[str]
    status: str  # "observation" | "blocked_pending_review" | "confirmed_fraud" | "dismissed_false_positive"
    created_at: str
    expires_at: str
    metadata: dict[str, Any] = field(default_factory=dict)

    def is_expired(self, now: datetime | None = None) -> bool:
        now_dt = now or datetime.now(timezone.utc)
        exp_dt = datetime.fromisoformat(self.expires_at)
        return now_dt >= exp_dt

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class GovernedIntelStore:
    """Enforces separation between raw observations and verified cross-account intelligence."""

    RAW_DATAPACK = "mekoshield-raw-signals"
    CONFIRMED_DATAPACK = "mekoshield-confirmed-intel"

    def __init__(self) -> None:
        self.raw_signals: dict[str, GovernedMemory] = {}
        self.confirmed_intel: dict[str, GovernedMemory] = {}

    def record_blocked_observation(
        self,
        account_id: str,
        entity_keys: list[str],
        signal_type: str,
        summary: str,
        confidence: float,
        evidence_refs: list[str],
        ttl_hours: int = 168,
    ) -> GovernedMemory:
        """Record a blocked event in raw_signals ONLY. Never auto-promotes to confirmed fraud."""
        now = datetime.now(timezone.utc)
        mem = GovernedMemory(
            memory_id=f"obs_{uuid.uuid4().hex[:10]}",
            datapack=self.RAW_DATAPACK,
            account_id=account_id,
            entity_keys=entity_keys,
            signal_type=signal_type,
            summary=summary,
            confidence=round(confidence, 3),
            evidence_refs=list(evidence_refs),
            status="blocked_pending_review",
            created_at=now.isoformat(),
            expires_at=(now + timedelta(hours=ttl_hours)).isoformat(),
        )
        self.raw_signals[mem.memory_id] = mem
        return mem

    def verify_and_promote(
        self,
        observation_id: str,
        analyst_confirmed: bool,
        ttl_days: int = 90,
    ) -> GovernedMemory:
        """Promote a raw observation to confirmed_intel ONLY after explicit verification."""
        obs = self.raw_signals.get(observation_id)
        if obs is None:
            raise KeyError(f"Observation {observation_id} not found in {self.RAW_DATAPACK}")

        if not analyst_confirmed:
            obs.status = "dismissed_false_positive"
            return obs

        obs.status = "verified_and_promoted"
        now = datetime.now(timezone.utc)
        intel = GovernedMemory(
            memory_id=f"intel_{uuid.uuid4().hex[:10]}",
            datapack=self.CONFIRMED_DATAPACK,
            account_id=obs.account_id,
            entity_keys=list(obs.entity_keys),
            signal_type=obs.signal_type,
            summary=f"VERIFIED ATO PATTERN: {obs.summary}",
            confidence=min(0.99, round(obs.confidence + 0.05, 3)),
            evidence_refs=list(obs.evidence_refs) + [obs.memory_id],
            status="confirmed_fraud",
            created_at=now.isoformat(),
            expires_at=(now + timedelta(days=ttl_days)).isoformat(),
        )
        self.confirmed_intel[intel.memory_id] = intel
        return intel

    def retrieve_cross_account_intel(
        self,
        entity_keys: list[str],
        now: datetime | None = None,
    ) -> list[GovernedMemory]:
        """Retrieve non-expired confirmed intelligence matching any device/IP entity key."""
        key_set = {k for k in entity_keys if k}
        matches: list[GovernedMemory] = []
        for intel in self.confirmed_intel.values():
            if intel.status != "confirmed_fraud":
                continue
            if intel.is_expired(now):
                continue
            if key_set.intersection(intel.entity_keys):
                matches.append(intel)
        return matches

    def evaluate_day2_event(
        self,
        account_id: str,
        device_id: str,
        device_fingerprint: str,
        ip_address: str,
        base_risk_score: float = 0.42,
    ) -> dict[str, Any]:
        """Evaluate a Day 2 event on Account B by checking confirmed cross-account intel first."""
        matches = self.retrieve_cross_account_intel([device_id, device_fingerprint, ip_address])
        if not matches:
            return {
                "account_id": account_id,
                "base_risk_score": base_risk_score,
                "final_risk_score": base_risk_score,
                "action": "ALLOW",
                "matched_intel": [],
                "reason": "No verified cross-account threat intelligence found (unverified blocks ignored).",
            }

        top = max(matches, key=lambda m: m.confidence)
        boosted = min(0.99, round(max(base_risk_score, 0.55) + 0.40 * top.confidence, 3))
        return {
            "account_id": account_id,
            "base_risk_score": base_risk_score,
            "final_risk_score": boosted,
            "action": "BLOCK_AND_CONTAIN" if boosted >= 0.80 else "CHALLENGE",
            "matched_intel": [m.to_dict() for m in matches],
            "reason": (
                f"Retrieved confirmed fraud intelligence ({top.memory_id}) from prior investigation "
                f"on {top.account_id} (evidence={top.evidence_refs}). Boosted risk {base_risk_score} -> {boosted}."
            ),
        }
