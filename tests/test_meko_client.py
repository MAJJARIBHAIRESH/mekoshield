import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mekoshield.meko_client import MekoContextClient


class TestMekoContextClient(unittest.TestCase):
    def test_memory_add_search_and_promote(self) -> None:
        client = MekoContextClient(mode="local", db_path=":memory:")
        mem_id = client.memory_add(
            agent_id="identity_agent",
            account_id="acc_1001",
            signal_type="foreign_auth_anomaly",
            content="Account acc_1001 failed login from RU 185.220.101.42 vs home US.",
            metadata={"step": 45},
        )
        hits = client.context_search("account acc_1001 foreign login RU", account_id="acc_1001")
        self.assertGreaterEqual(len(hits), 1)
        self.assertEqual(hits[0].item_id, mem_id)

        kb_id = client.memory_promote(mem_id, title="Confirmed Foreign Probe")
        self.assertTrue(kb_id.startswith("kb_"))
        stats = client.get_stats()
        self.assertEqual(stats["memories"], 1)
        self.assertEqual(stats["promoted"], 1)
        self.assertEqual(stats["knowledge"], 1)
        client.close()


if __name__ == "__main__":
    unittest.main()
