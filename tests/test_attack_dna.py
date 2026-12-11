import unittest
from mekoshield.attack_dna import AttackDNA, AttackDNAMatcher

class TestAttackDNA(unittest.TestCase):
    def test_matches_behavioral_dna_across_new_ip_and_account(self) -> None:
        matcher = AttackDNAMatcher()

        # Unconfirmed campaign must NOT be registered
        pending = AttackDNA(
            campaign_id="CAM-999",
            feature_vector={"new_device_fingerprint": 1.0},
            confidence=0.70,
            status="PENDING_REVIEW",
            evidence_refs=["EVT-999"],
        )
        self.assertFalse(matcher.register_attack_dna(pending))

        # Confirmed CAM-001 campaign registered
        cam001 = AttackDNA(
            campaign_id="CAM-001",
            feature_vector={
                "new_device_fingerprint": 1.0,
                "unusual_login_location": 1.0,
                "multiple_failed_logins": 1.0,
                "new_beneficiary": 1.0,
                "unusual_transfer_amount": 1.0,
            },
            confidence=0.94,
            status="CONFIRMED",
            evidence_refs=["EVT-101", "EVT-105", "EVT-110"],
        )
        self.assertTrue(matcher.register_attack_dna(cam001))

        # New attacker on a completely different IP and account shows 4 of the 5 traits
        new_event_vector = {
            "new_device_fingerprint": 1.0,
            "unusual_login_location": 1.0,
            "multiple_failed_logins": 0.0,
            "new_beneficiary": 1.0,
            "unusual_transfer_amount": 1.0,
        }
        matches = matcher.match_behavior(new_event_vector, min_similarity=0.70)
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].matched_campaign_id, "CAM-001")
        self.assertGreaterEqual(matches[0].similarity_score, 0.80)
        self.assertIn("New device fingerprint", matches[0].matching_characteristics)
        self.assertIn("New beneficiary", matches[0].matching_characteristics)

if __name__ == "__main__":
    unittest.main()
