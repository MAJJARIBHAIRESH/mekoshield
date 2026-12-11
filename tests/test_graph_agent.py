import unittest
from mekoshield.agents.graph_agent import FraudGraphAgent
from mekoshield.models import SecurityEvent


class TestFraudGraphAgent(unittest.TestCase):
    def test_detects_coordinated_ring_across_multiple_accounts(self) -> None:
        agent = FraudGraphAgent()

        # Account 1 uses rogue device and transfers to mule beneficiary
        e1 = SecurityEvent(
            "e1", 1, "2026-12-01T10:00:00Z", "acc_A", "transaction",
            "185.220.101.9", "RU", "Moscow", "dev_rogue_77", "fp_77",
            "HeadlessChrome/129.0", 4500.0, "EXT_MULE_99", True, True,
        )
        f1 = agent.ingest_event(e1, is_suspicious=True)
        self.assertEqual(f1.suspicious_cluster_size, 1)

        # Account 2 logs in later with the SAME rogue device (looks normal on its own)
        e2 = SecurityEvent(
            "e2", 2, "2026-12-01T10:15:00Z", "acc_B", "login",
            "198.51.100.40", "US", "Chicago", "dev_rogue_77", "fp_77",
            "Mozilla/5.0", 0.0, "", True, False,
        )
        f2 = agent.ingest_event(e2, is_suspicious=False)
        self.assertEqual(f2.suspicious_cluster_size, 2)
        self.assertGreaterEqual(f2.relationship_risk, 0.75)
        self.assertIn("device:dev_rogue_77", f2.shared_infrastructure)

        # Account 3 transfers to the SAME mule beneficiary -> 3-account ring!
        e3 = SecurityEvent(
            "e3", 3, "2026-12-01T10:30:00Z", "acc_C", "transaction",
            "203.0.113.88", "US", "Dallas", "dev_home_C", "fp_C",
            "Mozilla/5.0", 300.0, "EXT_MULE_99", True, False,
        )
        f3 = agent.ingest_event(e3, is_suspicious=False)
        self.assertEqual(f3.suspicious_cluster_size, 3)
        self.assertGreaterEqual(f3.relationship_risk, 0.85)


if __name__ == "__main__":
    unittest.main()
