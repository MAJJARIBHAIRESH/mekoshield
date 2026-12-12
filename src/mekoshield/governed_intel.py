"""Two-Datapack Governed Collective Intelligence with Anti-Poisoning Lifecycle."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any
import uuid

STATE_UNVERIFIED = "UNVERIFIED"
STATE_UNDER_INVESTIGATION = "UNDER_INVESTIGATION"
STATE_CONFIRMED = "CONFIRMED"
STATE_REJECTED = "REJECTED"
STATE_EXPIRED = "EXPIRED"


@dataclass
class MemoryAuditEntry:
    timestamp: str
    from_state: str
    to_state: str
    actor: str
    reason: str
    evidence_refs: list[str] = field(default_factory=list)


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
    status: str  # "UNVERIFIED" | "UNDER_INVESTIGATION" | "CONFIRMED" | "REJECTED" | "EXPIRED"
    created_at: str
    expires_at: str
    approved_by: str = "unapproved (quarantined)"
    audit_history: list[MemoryAuditEntry] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def is_expired(self, now: datetime | None = None) -> bool:
        if self.status == STATE_EXPIRED:
            return True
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

    def _record_transition(
        self,
        mem: GovernedMemory,
        to_state: str,
        actor: str,
        reason: str,
        extra_evidence: list[str] | None = None,
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        from_state = mem.status
        mem.status = to_state
        if to_state in {STATE_CONFIRMED, STATE_REJECTED}:
            mem.approved_by = actor
        if extra_evidence:
            mem.evidence_refs = list(dict.fromkeys(mem.evidence_refs + extra_evidence))
        mem.audit_history.append(
            MemoryAuditEntry(
                timestamp=now,
                from_state=from_state,
                to_state=to_state,
                actor=actor,
                reason=reason,
                evidence_refs=list(mem.evidence_refs),
            )
        )

    def record_blocked_observation(
        self,
        account_id: str,
        entity_keys: list[str],
        signal_type: str,
        summary: str,
        confidence: float,
        evidence_refs: list[str],
        ttl_hours: int = 168,
        actor: str = "CollectiveOrchestrator",
    ) -> GovernedMemory:
        """Record a blocked event in raw_signals as UNVERIFIED. Never auto-promotes."""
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
            status=STATE_UNVERIFIED,
            created_at=now.isoformat(),
            expires_at=(now + timedelta(hours=ttl_hours)).isoformat(),
            approved_by="unapproved (quarantined)",
            audit_history=[
                MemoryAuditEntry(
                    timestamp=now.isoformat(),
                    from_state="NONE",
                    to_state=STATE_UNVERIFIED,
                    actor=actor,
                    reason="Initial observation quarantined in raw-signals; blocked from auto-promotion.",
                    evidence_refs=list(evidence_refs),
                )
            ],
        )
        self.raw_signals[mem.memory_id] = mem
        return mem

    def escalate_to_investigation(
        self,
        observation_id: str,
        actor: str = "FraudGraphAgent + BehavioralAgent",
        reason: str = "Cross-agent anomaly correlated; escalated to UNDER_INVESTIGATION.",
        extra_evidence: list[str] | None = None,
    ) -> GovernedMemory:
        """Move an UNVERIFIED observation into UNDER_INVESTIGATION while corroborating evidence."""
        obs = self.raw_signals.get(observation_id)
        if obs is None:
            raise KeyError(f"Observation {observation_id} not found in {self.RAW_DATAPACK}")
        if obs.status == STATE_UNVERIFIED:
            self._record_transition(obs, STATE_UNDER_INVESTIGATION, actor, reason, extra_evidence)
        return obs

    def verify_and_promote(
        self,
        observation_id: str,
        analyst_confirmed: bool,
        ttl_days: int = 90,
        approver: str = "lead_analyst@mekoshield",
        reason: str | None = None,
    ) -> GovernedMemory:
        """Promote to CONFIRMED in confirmed_intel or mark REJECTED after explicit review."""
        obs = self.raw_signals.get(observation_id)
        if obs is None:
            raise KeyError(f"Observation {observation_id} not found in {self.RAW_DATAPACK}")

        if not analyst_confirmed:
            self._record_transition(
                obs,
                STATE_REJECTED,
                actor=approver,
                reason=reason or "Pattern rejected as false positive / adversarial noise; blocked from Confirmed Intel.",
            )
            for iid, rec in list(self.confirmed_intel.items()):
                if observation_id in rec.evidence_refs:
                    self.confirmed_intel.pop(iid, None)
            return obs

        self._record_transition(
            obs,
            STATE_CONFIRMED,
            actor=approver,
            reason=reason or "Verified multi-agent evidence and approved one-way promotion to Confirmed Intel.",
        )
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
            status=STATE_CONFIRMED,
            created_at=now.isoformat(),
            expires_at=(now + timedelta(days=ttl_days)).isoformat(),
            approved_by=approver,
            audit_history=list(obs.audit_history),
        )
        self.confirmed_intel[intel.memory_id] = intel
        return intel

    def expire_stale_intelligence(
        self,
        observation_id: str | None = None,
        actor: str = "TTL_Governance_Sweeper",
        now: datetime | None = None,
    ) -> int:
        """Expire intelligence past its TTL or flagged for review so stale patterns stop blocking."""
        expired_count = 0
        for iid, intel in list(self.confirmed_intel.items()):
            is_target = observation_id is not None and (
                iid == observation_id or observation_id in intel.evidence_refs
            )
            if is_target or intel.is_expired(now):
                self._record_transition(
                    intel,
                    STATE_EXPIRED,
                    actor=actor,
                    reason="Intelligence TTL expired or flagged for mandatory review; removed from active blocking.",
                )
                self.confirmed_intel.pop(iid, None)
                expired_count += 1

        if observation_id and observation_id in self.raw_signals:
            obs = self.raw_signals[observation_id]
            if obs.status == STATE_CONFIRMED:
                self._record_transition(
                    obs,
                    STATE_EXPIRED,
                    actor=actor,
                    reason="Confirmed intelligence expired after TTL review window.",
                )
        return expired_count

    def retrieve_cross_account_intel(
        self,
        entity_keys: list[str],
        now: datetime | None = None,
    ) -> list[GovernedMemory]:
        """Retrieve non-expired CONFIRMED intelligence matching any device/IP entity key."""
        self.expire_stale_intelligence(now=now)
        key_set = {k for k in entity_keys if k}
        matches: list[GovernedMemory] = []
        for intel in self.confirmed_intel.values():
            if intel.status != STATE_CONFIRMED:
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
        """Evaluate a Day 2 event on Account B by checking CONFIRMED cross-account intel first."""
        matches = self.retrieve_cross_account_intel([device_id, device_fingerprint, ip_address])
        if not matches:
            return {
                "account_id": account_id,
                "base_risk_score": base_risk_score,
                "final_risk_score": base_risk_score,
                "action": "ALLOW",
                "matched_intel": [],
                "reason": "No CONFIRMED cross-account threat intelligence found (UNVERIFIED, UNDER_INVESTIGATION, REJECTED, or EXPIRED records ignored).",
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
                f"Retrieved CONFIRMED fraud intelligence ({top.memory_id}, approved_by={top.approved_by}) "
                f"from prior investigation on {top.account_id} (evidence={top.evidence_refs}). Boosted risk {base_risk_score} -> {boosted}."
            ),
        }

