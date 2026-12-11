"""Domain models for MekoShield ATO defense."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class SecurityEvent:
    event_id: str
    step: int
    timestamp: str
    account_id: str
    event_type: str  # login | device_change | password_reset | mfa_reset | transaction
    ip_address: str
    country: str
    city: str
    device_id: str
    device_fingerprint: str
    user_agent: str
    amount_usd: float = 0.0
    recipient_account: str = ""
    success: bool = True
    # Ground-truth labels for benchmark evaluation (never read by agents!)
    is_attack: bool = False
    campaign_id: str = ""
    campaign_phase: str = ""  # probe | device_hijack | credential_reset | drain
    is_takeover_terminal: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RiskSignal:
    signal_id: str
    agent_id: str
    account_id: str
    event_id: str
    step: int
    signal_type: str
    severity: float  # 0.0 to 1.0
    summary: str
    evidence: dict[str, Any] = field(default_factory=dict)
    memory_id: str = ""
    promoted_to_knowledge: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AgentAssessment:
    agent_id: str
    event_id: str
    account_id: str
    step: int
    local_score: float
    retrieved_memories_count: int
    retrieved_knowledge_count: int
    context_tokens_used: int
    latency_ms: float
    signals: list[RiskSignal] = field(default_factory=list)
    rationale: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["signals"] = [s.to_dict() for s in self.signals]
        return d


@dataclass
class DecisionTrace:
    trace_id: str
    event_id: str
    account_id: str
    step: int
    timestamp: str
    action: str  # ALLOW | CHALLENGE | BLOCK_AND_CONTAIN
    combined_risk_score: float
    shared_memory_enabled: bool
    contributing_agents: list[str]
    retrieved_context_ids: list[str]
    promoted_memory_ids: list[str]
    total_tokens: int
    total_latency_ms: float
    reasoning_steps: list[str]
    outcome_note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CampaignEvaluation:
    campaign_id: str
    account_id: str
    attack_pattern: str
    start_step: int
    terminal_step: int
    detected_step: int | None
    caught_before_takeover: bool
    steps_early: int
    action_taken: str
    trace_id: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RunMetrics:
    mode_name: str
    shared_memory_enabled: bool
    total_events: int
    total_campaigns: int
    campaigns_caught_before_takeover: int
    campaigns_missed_or_late: int
    detection_rate_pct: float
    avg_steps_early: float
    false_positives: int
    false_positive_rate_pct: float
    memories_saved: int
    memories_promoted: int
    total_tokens: int
    avg_tokens_per_event: float
    avg_latency_ms: float
    campaign_results: list[CampaignEvaluation] = field(default_factory=list)
    sample_traces: list[DecisionTrace] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["campaign_results"] = [c.to_dict() for c in self.campaign_results]
        d["sample_traces"] = [t.to_dict() for t in self.sample_traces]
        return d
