import unittest
from datetime import datetime, timedelta, timezone
from mekoshield.governed_intel import GovernedIntelStore


class TestGovernedIntel(unittest.TestCase):
    def test_blocked_event_never_auto_confirms_until_verified(self) -> None:
        store = GovernedIntelStore()

        # Day 1: Account A blocked -> stored in raw_signals only
        obs = store.record_blocked_observation(
            account_id="acc_A",
            entity_keys=["dev_rogue_01", "fp_rogue_01"],
            signal_type="headless_foreign_takeover",
            summary="Foreign login + HeadlessChrome takeover attempt",
            confidence=0.92,
            evidence_refs=["tr_day1_001", "evt_45"],
        )
        self.assertEqual(obs.status, "blocked_pending_review")
        self.assertEqual(len(store.confirmed_intel), 0)

        # Before analyst verification: Account B on Day 2 is NOT blocked by unverified observation
        pre_verify = store.evaluate_day2_event("acc_B", "dev_rogue_01", "fp_rogue_01", "185.220.101.5")
        self.assertEqual(pre_verify["action"], "ALLOW")

        # Analyst verifies fraud -> promotes to confirmed_intel
        intel = store.verify_and_promote(obs.memory_id, analyst_confirmed=True, ttl_days=30)
        self.assertEqual(intel.status, "confirmed_fraud")
        self.assertEqual(len(store.confirmed_intel), 1)

        # Day 2: Same device appears on Account B -> retrieves Day 1 intel and blocks immediately
        post_verify = store.evaluate_day2_event("acc_B", "dev_rogue_01", "fp_rogue_01", "185.220.101.5")
        self.assertEqual(post_verify["action"], "BLOCK_AND_CONTAIN")
        self.assertGreaterEqual(post_verify["final_risk_score"], 0.90)

        # After expiry TTL -> expired intel is ignored
        future = datetime.now(timezone.utc) + timedelta(days=31)
        self.assertEqual(store.retrieve_cross_account_intel(["dev_rogue_01"], now=future), [])


if __name__ == "__main__":
    unittest.main()
