"""Attack DNA behavioral fingerprinting and weighted similarity matching."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

# Behavioral dimensions and domain weights (higher weight = stronger ATO indicator)
DNA_FEATURE_WEIGHTS: dict[str, float] = {
    "new_device_fingerprint": 0.24,
    "unusual_login_location": 0.20,
    "multiple_failed_logins": 0.16,
    "new_beneficiary": 0.22,
    "unusual_transfer_amount": 0.18,
    "headless_or_scripted_ua": 0.20,
    "credential_or_mfa_reset": 0.22,
}

DNA_LABELS: dict[str, str] = {
    "new_device_fingerprint": "New device fingerprint",
    "unusual_login_location": "Unusual login location",
    "multiple_failed_logins": "Multiple failed login attempts",
    "new_beneficiary": "New beneficiary",
    "unusual_transfer_amount": "Unusual transfer amount",
    "headless_or_scripted_ua": "Headless or automated browser",
    "credential_or_mfa_reset": "Credential or MFA reset",
}

@dataclass
class AttackDNA:
    campaign_id: str
    feature_vector: dict[str, float]  # feature_name -> 0.0..1.0
    confidence: float
    status: str  # "PENDING_REVIEW" | "CONFIRMED"
    evidence_refs: list[str] = field(default_factory=list)

    @property
    def characteristics(self) -> list[str]:
        return [
            DNA_LABELS.get(k, k)
            for k, v in self.feature_vector.items()
            if v >= 0.5
        ]

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["characteristics"] = self.characteristics
        return d

@dataclass
class DNAMatchResult:
    matched_campaign_id: str
    similarity_score: float
    confidence: float
    matching_characteristics: list[str]
    evidence_refs: list[str]
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

class AttackDNAMatcher:
    """Stores confirmed Attack DNA profiles and scores incoming behavioral vectors."""

    def __init__(self) -> None:
        self.confirmed_profiles: dict[str, AttackDNA] = {}

    def register_attack_dna(self, dna: AttackDNA) -> bool:
        """Only CONFIRMED attack campaigns are added to active Attack DNA memory."""
        if dna.status != "CONFIRMED":
            return False
        self.confirmed_profiles[dna.campaign_id] = dna
        return True

    def match_behavior(
        self,
        observed_vector: dict[str, float],
        min_similarity: float = 0.60,
    ) -> list[DNAMatchResult]:
        """Compare an observed behavioral vector against all confirmed Attack DNA profiles."""
        results: list[DNAMatchResult] = []
        for dna in self.confirmed_profiles.values():
            if dna.status != "CONFIRMED":
                continue

            matched_weight = 0.0
            total_template_weight = 0.0
            shared_traits: list[str] = []

            for feat, target_val in dna.feature_vector.items():
                if target_val <= 0.0:
                    continue
                w = DNA_FEATURE_WEIGHTS.get(feat, 0.15)
                total_template_weight += w * target_val
                obs_val = max(0.0, min(1.0, observed_vector.get(feat, 0.0)))
                if obs_val > 0.0:
                    overlap = min(target_val, obs_val)
                    matched_weight += w * overlap
                    if obs_val >= 0.5 and target_val >= 0.5:
                        shared_traits.append(DNA_LABELS.get(feat, feat))

            if total_template_weight <= 0.0:
                continue

            similarity = round(matched_weight / total_template_weight, 3)
            if similarity >= min_similarity:
                summary = (
                    f"Matched Attack DNA {dna.campaign_id} (similarity={similarity:.2f}, "
                    f"confidence={dna.confidence:.2f}) on: {', '.join(shared_traits)}."
                )
                results.append(
                    DNAMatchResult(
                        matched_campaign_id=dna.campaign_id,
                        similarity_score=similarity,
                        confidence=dna.confidence,
                        matching_characteristics=shared_traits,
                        evidence_refs=list(dna.evidence_refs),
                        summary=summary,
                    )
                )

        results.sort(key=lambda r: r.similarity_score, reverse=True)
        return results
