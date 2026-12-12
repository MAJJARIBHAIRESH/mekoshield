"""Evidence-grounded investigation timeline builder backed strictly by recorded agent outputs."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from mekoshield.agents.graph_agent import GraphRiskFinding
from mekoshield.attack_dna import DNAMatchResult
from mekoshield.governed_intel import GovernedMemory

@dataclass
class BehavioralFinding:
    agent_id: str
    account_id: str
    event_id: str
    step: int
    deviation_score: float
    observed_signals: list[str]
    evidence_ids: list[str]

@dataclass
class TimelineStep:
    step: int
    timestamp: str
    stage: str
    contributing_agent: str
    available_evidence: list[str]
    retrieved_historical_memory: list[str]
    decision_rationale: str
    risk_score: float
    recommended_action: str  # ALLOW | CHALLENGE | BLOCK_AND_CONTAIN

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

@dataclass
class InvestigationTimeline:
    investigation_id: str
    account_id: str
    final_action: str
    final_risk_score: float
    steps: list[TimelineStep] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["steps"] = [s.to_dict() for s in self.steps]
        return d

class EvidenceTimelineBuilder:
    """Constructs an auditable timeline strictly from recorded outputs (zero unsupported claims)."""

    def build_timeline(
        self,
        investigation_id: str,
        account_id: str,
        timestamp: str,
        behavioral: BehavioralFinding,
        graph_finding: GraphRiskFinding | None = None,
        retrieved_intel: list[GovernedMemory] | None = None,
        dna_matches: list[DNAMatchResult] | None = None,
    ) -> InvestigationTimeline:
        steps: list[TimelineStep] = []
        intel_list = retrieved_intel or []
        dna_list = dna_matches or []

        # Stage 1: Behavioral Agent deviation check (backed strictly by behavioral.observed_signals)
        beh_evidence = list(behavioral.observed_signals) + [f"ref:{e}" for e in behavioral.evidence_ids]
        steps.append(
            TimelineStep(
                step=behavioral.step,
                timestamp=timestamp,
                stage="1. Behavioral Deviation Analysis",
                contributing_agent=behavioral.agent_id,
                available_evidence=beh_evidence if beh_evidence else ["No behavioral anomalies observed"],
                retrieved_historical_memory=["None (local telemetry evaluation)"],
                decision_rationale=(
                    f"Recorded behavioral deviation score={behavioral.deviation_score:.2f} "
                    f"from {len(behavioral.observed_signals)} observed signal(s)."
                ),
                risk_score=round(behavioral.deviation_score, 3),
                recommended_action="CHALLENGE" if behavioral.deviation_score >= 0.50 else "ALLOW",
            )
        )

        # Stage 2: FraudGraphAgent ring & infrastructure discovery
        graph_risk = 0.0
        if graph_finding is not None:
            graph_risk = graph_finding.relationship_risk
            g_ev = [
                f"cluster_id={graph_finding.cluster_id}",
                f"linked_accounts={','.join(graph_finding.linked_accounts)}",
                f"shared_infra={','.join(graph_finding.shared_infrastructure) or 'none'}",
                f"connection_freq={graph_finding.connection_frequency}",
            ]
            steps.append(
                TimelineStep(
                    step=behavioral.step,
                    timestamp=timestamp,
                    stage="2. FraudGraphAgent Infrastructure Correlation",
                    contributing_agent="fraud_graph_agent",
                    available_evidence=g_ev,
                    retrieved_historical_memory=[
                        f"Graph subgraph nodes={graph_finding.evidence.get('nodes_in_cluster', 0)}, "
                        f"flagged={graph_finding.evidence.get('flagged_nodes', 0)}"
                    ],
                    decision_rationale=graph_finding.summary,
                    risk_score=round(graph_risk, 3),
                    recommended_action="CHALLENGE" if graph_risk >= 0.55 else "ALLOW",
                )
            )

        # Stage 3: Meko Governed Intelligence & Attack DNA Retrieval
        mem_refs: list[str] = []
        dna_evidence: list[str] = []
        intel_boost = 0.0

        for m in intel_list:
            if m.status in {"CONFIRMED", "confirmed_fraud"}:
                mem_refs.append(
                    f"{m.memory_id} [datapack={m.datapack}, status={m.status}, "
                    f"conf={m.confidence:.2f}, evidence={','.join(m.evidence_refs)}]"
                )
                intel_boost = max(intel_boost, m.confidence)

        for d in dna_list:
            mem_refs.append(
                f"AttackDNA:{d.matched_campaign_id} [sim={d.similarity_score:.2f}, "
                f"conf={d.confidence:.2f}, evidence={','.join(d.evidence_refs)}]"
            )
            dna_evidence.extend(d.matching_characteristics)
            intel_boost = max(intel_boost, round(d.similarity_score * d.confidence, 3))

        steps.append(
            TimelineStep(
                step=behavioral.step,
                timestamp=timestamp,
                stage="3. Meko Confirmed Intelligence & Attack DNA Retrieval",
                contributing_agent="meko_context_engine",
                available_evidence=dna_evidence if dna_evidence else ["Queried confirmed intelligence datapack"],
                retrieved_historical_memory=mem_refs if mem_refs else ["No confirmed historical intelligence matched"],
                decision_rationale=(
                    f"Retrieved {len(mem_refs)} verified intelligence record(s) from Meko."
                    if mem_refs
                    else "Zero confirmed intelligence records matched; unverified observations excluded."
                ),
                risk_score=round(intel_boost, 3),
                recommended_action="CHALLENGE" if intel_boost >= 0.60 else "ALLOW",
            )
        )

        # Stage 4: CollectiveOrchestrator Final Evidence-Grounded Verdict
        combined = min(
            0.99,
            round(max(behavioral.deviation_score, graph_risk, intel_boost) + (0.12 if (graph_risk > 0 and intel_boost > 0) else 0.0), 3),
        )
        if combined >= 0.80:
            final_action = "BLOCK_AND_CONTAIN"
        elif combined >= 0.50:
            final_action = "CHALLENGE"
        else:
            final_action = "ALLOW"

        contributing = [behavioral.agent_id]
        if graph_finding and graph_finding.relationship_risk > 0:
            contributing.append("fraud_graph_agent")
        if mem_refs:
            contributing.append("meko_confirmed_intel")

        all_ev = list(behavioral.observed_signals) + dna_evidence
        if graph_finding and graph_finding.shared_infrastructure:
            all_ev.extend(graph_finding.shared_infrastructure)

        rationale = (
            f"Final action {final_action} (combined_risk={combined:.2f}) supported by "
            f"{len(all_ev)} recorded evidence item(s) and {len(mem_refs)} verified Meko memory reference(s)."
        )
        steps.append(
            TimelineStep(
                step=behavioral.step,
                timestamp=timestamp,
                stage="4. CollectiveOrchestrator Containment Decision",
                contributing_agent=" + ".join(contributing),
                available_evidence=all_ev if all_ev else ["Nominal telemetry"],
                retrieved_historical_memory=mem_refs if mem_refs else ["None"],
                decision_rationale=rationale,
                risk_score=combined,
                recommended_action=final_action,
            )
        )

        return InvestigationTimeline(
            investigation_id=investigation_id,
            account_id=account_id,
            final_action=final_action,
            final_risk_score=combined,
            steps=steps,
        )
