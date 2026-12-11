import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mekoshield.config import Settings
from mekoshield.runner import run_ab_benchmark


class TestMekoShieldPipeline(unittest.TestCase):
    def test_collective_memory_outperforms_isolated_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            settings = Settings(
                meko_mode="local",
                meko_base_url="http://127.0.0.1:7777",
                meko_api_token="",
                meko_datapack_id="test-dp",
                meko_db_path=":memory:",
                event_count=600,
                seed=42,
                dashboard_port=8088,
            )
            report = run_ab_benchmark(settings=settings, output_dir=tmpdir)
            wm = report["with_meko"]
            wo = report["without_meko"]

            self.assertGreater(
                wm["campaigns_caught_before_takeover"],
                wo["campaigns_caught_before_takeover"],
            )
            self.assertEqual(wm["false_positives"], 0)
            self.assertGreater(wm["memories_promoted"], 0)
            self.assertGreater(report["comparison"]["token_savings_pct"], 0.0)


if __name__ == "__main__":
    unittest.main()
