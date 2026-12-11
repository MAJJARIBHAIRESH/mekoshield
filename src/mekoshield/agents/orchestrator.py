"""Collective Memory Fusion & Takeover Intervention Orchestrator."""

from __future__ import annotations

import uuid

from mekoshield.agents.device_agent import DeviceAgent
from mekoshield.agents.identity_agent import IdentityAgent
from mekoshield.agents.transaction_agent import TransactionAgent
from mekoshield.data_generator import AccountProfile
from mekoshield.meko_client import MekoContextClient
from mekoshield.models import DecisionTrace, SecurityEvent


class CollectiveOrchestrator:
    """Coordinates Identity, Device, and Transaction agents over Meko Collective Memory."""

    BLOCK_THRESHOLD = 0.75
    CHALLENGE_THRESHOLD = 0.48

    def __init__(
        self,
        meko: MekoContextClient,
        profiles: dict[str, AccountProfile],
        shared_memory_enabled: bool = True,
    ) -> None:
        self.meko = meko
        self.profiles = profiles
        self.shared_memory_enabled = shared_memory_enabled
        self.contained_accounts: set[str] = set()
        self._promoted_patterns: set[str] = set()

        self.identity_agent = IdentityAgent(meko, profiles, shared_memory_enabled)
        self.device_agent = DeviceAgent(meko, profiles, shared_memory_enabled)
        self.transaction_agent = TransactionAgent(meko, profiles, shared_memory_enabled)

        if self.shared_memory_enabled:
            self._seed_initial_knowledge()

    def _seed_initial_knowledge(self) -> None:
        self.meko.knowledgebase_upload_document(
            title="ATO Playbook: Multi-Step Takeover Kill Chain",
            content=(
                "Account Takeover (ATO) campaigns typically unfold across 3-4 steps: "
                "1) foreign probe or session hijack, 2) device_change or untrusted fingerprint bind, "
                "3) mfa_reset or password_reset, and 4) high-value drain transaction. "
                "Containing at step 2 or 3 prevents financial loss."
            ),
            metadata={"category": "playbook", "severity": "high"},
        )

    def process_event(self, event: SecurityEvent) -> DecisionTrace:
        a_id = self.identity_agent.assess(event)
        a_dev = self.device_agent.assess(event)
        a_tx = self.transaction_agent.assess(event)
        assessments = [a_id, a_dev, a_tx]

        max_local = max(a.local_score for a in assessments)
        active_agents = [a for a in assessments if a.local_score >= 0.30]

        retrieved_ids: list[str] = []
        prior_distinct_agents: set[str] = set()
        if self.shared_memory_enabled:
            hits = self.meko.context_search(
                query=f"account {event.account_id} risk signal {event.event_type}",
                account_id=event.account_id,
                top_k=6,
            )
            for h in hits:
                retrieved_ids.append(h.item_id)
                if h.bucket == "memory" and h.agent_id != "orchestrator":
                    prior_distinct_agents.add(h.agent_id)

        if self.shared_memory_enabled:
            collective_bonus = 0.0
            if len(prior_distinct_agents) >= 2 and max_local >= 0.35:
                collective_bonus = 0.32
            elif len(prior_distinct_agents) == 1 and len(active_agents) >= 1 and max_local >= 0.40:
                collective_bonus = 0.25
            combined_score = min(0.99, max_local + collective_bonus)
        else:
            # Isolated baseline: no cross-step shared memory; single-agent ceiling on pre-drain events
            combined_score = min(0.70, max_local) if event.event_type != "transaction" else min(0.99, max_local)

        if event.account_id in self.contained_accounts or combined_score >= self.BLOCK_THRESHOLD:
            action = "BLOCK_AND_CONTAIN"
            self.contained_accounts.add(event.account_id)
        elif combined_score >= self.CHALLENGE_THRESHOLD:
            action = "CHALLENGE"
        else:
            action = "ALLOW"

        # Self-learning loop: promote confirmed multi-agent ATO pattern to Shared Knowledge
        promoted_ids: list[str] = []
        if self.shared_memory_enabled and action == "BLOCK_AND_CONTAIN":
            for a in assessments:
                for sig in a.signals:
                    pattern_key = f"{sig.agent_id}:{sig.signal_type}"
                    if sig.memory_id and pattern_key not in self._promoted_patterns:
                        kb_id = self.meko.memory_promote(
                            sig.memory_id,
                            title=f"Confirmed ATO Signal ({sig.signal_type})",
                        )
                        sig.promoted_to_knowledge = True
                        promoted_ids.append(kb_id)
                        self._promoted_patterns.add(pattern_key)

        total_tokens = sum(a.context_tokens_used for a in assessments)
        total_latency = round(sum(a.latency_ms for a in assessments), 3)
        reasoning = [
            f"{a.agent_id}: score={a.local_score:.2f} ({a.rationale})"
            for a in assessments
        ]
        if self.shared_memory_enabled and prior_distinct_agents:
            reasoning.append(
                f"Meko Collective Memory linked prior signals from: {', '.join(sorted(prior_distinct_agents))}"
            )
        if promoted_ids:
            reasoning.append(
                f"Self-Learning Loop promoted {len(promoted_ids)} memory item(s) to Shared Knowledge"
            )

        trace = DecisionTrace(
            trace_id=f"tr_{uuid.uuid4().hex[:12]}",
            event_id=event.event_id,
            account_id=event.account_id,
            step=event.step,
            timestamp=event.timestamp,
            action=action,
            combined_risk_score=round(combined_score, 4),
            shared_memory_enabled=self.shared_memory_enabled,
            contributing_agents=[a.agent_id for a in active_agents],
            retrieved_context_ids=retrieved_ids,
            promoted_memory_ids=promoted_ids,
            total_tokens=total_tokens,
            total_latency_ms=total_latency,
            reasoning_steps=reasoning,
        )
        self.meko.trace_record(trace.to_dict())
        return trace
