import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mekoshield.data_generator import generate_event_stream


class TestDataGenerator(unittest.TestCase):
    def test_stream_size_and_planted_campaigns(self) -> None:
        events, profiles, campaigns = generate_event_stream(total_events=2000, seed=42)
        self.assertEqual(len(events), 2000)
        self.assertEqual(len(profiles), 80)
        self.assertGreaterEqual(len(campaigns), 15)

        attack_events = [e for e in events if e.is_attack]
        terminal_events = [e for e in events if e.is_takeover_terminal]
        self.assertEqual(len(terminal_events), len(campaigns))
        self.assertEqual(len(attack_events), len(campaigns) * 4)


if __name__ == "__main__":
    unittest.main()
