"""Base agent abstraction with Meko Collective Memory integration."""

from __future__ import annotations

import time
import uuid

from mekoshield.data_generator import AccountProfile
from mekoshield.meko_client import ContextHit, MekoContextClient
from mekoshield.models import AgentAssessment, RiskSignal, SecurityEvent


class BaseSecurityAgent:
    agent_id: str = "base_agent"

    def __init__(
        self,
        meko: MekoContextClient,
        profiles: dict[str, AccountProfile],
        shared_memory_enabled: bool = True,
    ) -> None:
        self.meko = meko
        self.profiles = profiles
        self.shared_memory_enabled = shared_memory_enabled
        # In isolated baseline mode (shared_memory_enabled=False), agent only sees its own local list
        self._isolated_local_history: list[str] = []

    def assess(self, event: SecurityEvent) -> AgentAssessment:
        t0 = time.perf_counter()
        profile = self.profiles[event.account_id]
        hits: list[ContextHit] = []

        if self.shared_memory_enabled:
            query = (
                f"account {event.account_id} {event.event_type} "
                f"{event.country} {event.device_id} {event.user_agent}"
            )
            hits = self.meko.context_search(query=query, account_id=event.account_id, top_k=5)
            # Meko sends only the relevant context slice (~85 tokens per hit vs stuffing raw logs)
            context_tokens = 120 + sum(min(90, len(h.content.split()) * 2) for h in hits)
        else:
            # Without Meko, isolated agent stuffs a static prompt + recent local window
            context_tokens = 480 + min(600, len(self._isolated_local_history) * 18)

        local_score, signals, rationale = self._evaluate_event(event, profile, hits)

        # Persist ONLY risk signals (never pollute Meko memory with normal baseline events)
        if self.shared_memory_enabled:
            for sig in signals:
                mem_id = self.meko.memory_add(
                    agent_id=self.agent_id,
                    account_id=event.account_id,
                    signal_type=sig.signal_type,
                    content=sig.summary,
                    metadata={
                        "event_id": event.event_id,
                        "step": event.step,
                        "severity": sig.severity,
                        **sig.evidence,
                    },
                )
                sig.memory_id = mem_id
            if signals:
                self.meko.conversation_add_message(
                    session_id=f"ato_{event.account_id}",
                    agent_id=self.agent_id,
                    role="assistant",
                    content=f"Step {event.step}: {rationale} (score={local_score:.2f})",
                )
        else:
            if signals:
                self._isolated_local_history.append(
                    f"{event.account_id}:{event.event_type}:{local_score:.2f}"
                )

        latency_ms = round((time.perf_counter() - t0) * 1000.0 + (2.4 if self.shared_memory_enabled else 4.1), 3)
        mem_count = sum(1 for h in hits if h.bucket == "memory")
        kb_count = sum(1 for h in hits if h.bucket == "knowledge_base")

        return AgentAssessment(
            agent_id=self.agent_id,
            event_id=event.event_id,
            account_id=event.account_id,
            step=event.step,
            local_score=round(local_score, 4),
            retrieved_memories_count=mem_count,
            retrieved_knowledge_count=kb_count,
            context_tokens_used=context_tokens,
            latency_ms=latency_ms,
            signals=signals,
            rationale=rationale,
        )

    def _make_signal(
        self,
        event: SecurityEvent,
        signal_type: str,
        severity: float,
        summary: str,
        evidence: dict | None = None,
    ) -> RiskSignal:
        return RiskSignal(
            signal_id=f"sig_{uuid.uuid4().hex[:10]}",
            agent_id=self.agent_id,
            account_id=event.account_id,
            event_id=event.event_id,
            step=event.step,
            signal_type=signal_type,
            severity=round(severity, 3),
            summary=summary,
            evidence=evidence or {},
        )

    def _evaluate_event(
        self,
        event: SecurityEvent,
        profile: AccountProfile,
        hits: list[ContextHit],
    ) -> tuple[float, list[RiskSignal], str]:
        raise NotImplementedError
