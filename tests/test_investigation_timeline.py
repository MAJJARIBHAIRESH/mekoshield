import unittest
from mekoshield.agents.graph_agent import FraudGraphAgent
from mekoshield.attack_dna import AttackDNA, AttackDNAMatcher
from mekoshield.governed_intel import GovernedIntelStore
from mekoshield.investigation_timeline import BehavioralFinding, EvidenceTimelineBuilder
from mekoshield.models import SecurityEvent

class TestInvestigationTimeline(unittest.TestCase):
    def test_timeline_contains_only_recorded_evidence_and_retrieved_memories(self) -> None:
        # 1. Behavioral agent detects deviation
        beh = BehavioralFinding(
            agent_id="behavioral_agent",
            account_id="acc_B",
            event_id="EVT-205",
            step=12,
            deviation_score=0.64,
            observed_signals=["Unusual login location (RU)", "New device fingerprint (dev_rogue_77)"],
            evidence_ids=["EVT-205"],
        )

        # 2. FraudGraphAgent discovers link to earlier campaign on acc_A
        g_agent = FraudGraphAgent()
        g_agent.ingest_event(
            SecurityEvent("EVT-101", 1, "2026-12-01T10:00:00Z", "acc_A", "login", "185.220.101.9", "RU", "Moscow", "dev_rogue_77", "fp_77", "HeadlessChrome", 0.0, "", True, True),
            is_suspicious=True,
        )
        g_find = g_agent.ingest_event(
            SecurityEvent("EVT-205", 12, "2026-12-02T10:00:00Z", "acc_B", "login", "185.220.101.9", "RU", "Moscow", "dev_rogue_77", "fp_77", "HeadlessChrome", 0.0, "", True, False),
            is_suspicious=False,
        )

        # 3. Meko retrieves confirmed investigation + Attack DNA
        store = GovernedIntelStore()
        obs = store.record_blocked_observation("acc_A", ["dev_rogue_77"], "ato_ring", "Day 1 attack", 0.92, ["EVT-101"])
        intel = store.verify_and_promote(obs.memory_id, analyst_confirmed=True)

        matcher = AttackDNAMatcher()
        matcher.register_attack_dna(
            AttackDNA("CAM-001", {"new_device_fingerprint": 1.0, "unusual_login_location": 1.0}, 0.94, "CONFIRMED", ["EVT-101"])
        )
        dna_hits = matcher.match_behavior({"new_device_fingerprint": 1.0, "unusual_login_location": 1.0})

        # 4. Build strictly evidence-grounded timeline
        builder = EvidenceTimelineBuilder()
        timeline = builder.build_timeline(
            investigation_id="INV-2026-009",
            account_id="acc_B",
            timestamp="2026-12-02T10:00:05Z",
            behavioral=beh,
            graph_finding=g_find,
            retrieved_intel=[intel],
            dna_matches=dna_hits,
        )

        self.assertEqual(timeline.final_action, "BLOCK_AND_CONTAIN")
        self.assertEqual(len(timeline.steps), 4)
        self.assertIn("EVT-101", timeline.steps[2].retrieved_historical_memory[0])
        self.assertIn("CAM-001", timeline.steps[2].retrieved_historical_memory[1])

if __name__ == "__main__":
    unittest.main()
