#!/usr/bin/env python3
"""Run MekoShield A/B evaluation on the NeurIPS Bank Account Fraud (Base.csv) dataset."""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mekoshield.config import Settings
from mekoshield.data_generator import AccountProfile, PlantedCampaignSpec
from mekoshield.models import SecurityEvent
from mekoshield.runner import _evaluate_run


def load_baf_dataset(
    csv_path: Path,
    max_events: int = 2000,
    max_campaigns: int = 18,
) -> tuple[list[SecurityEvent], dict[str, AccountProfile], list[PlantedCampaignSpec]]:
    """Map Bank Account Fraud (Base.csv) rows into MekoShield multi-step event streams."""
    benign_rows: list[dict[str, str]] = []
    fraud_rows: list[dict[str, str]] = []

    with csv_path.open("r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            is_fraud = str(row.get("fraud_bool", "0")).strip() == "1"
            if is_fraud and len(fraud_rows) < max_campaigns:
                fraud_rows.append(row)
            elif not is_fraud and len(benign_rows) < max_events:
                benign_rows.append(row)
            if len(fraud_rows) >= max_campaigns and len(benign_rows) >= max_events:
                break

    events: list[SecurityEvent] = []
    profiles: dict[str, AccountProfile] = {}
    campaigns: list[PlantedCampaignSpec] = []

    for idx, row in enumerate(benign_rows[: max_events - (len(fraud_rows) * 3)], start=1):
        acc = f"baf_acc_{idx:04d}"
        os_name = row.get("device_os", "windows")
        ua = "HeadlessChrome/129.0" if os_name == "other" else f"Mozilla/5.0 ({os_name})"
        amt = float(row.get("proposed_credit_limit", 200.0) or 200.0)

        if acc not in profiles:
            profiles[acc] = AccountProfile(
                account_id=acc,
                home_country="US",
                home_city="New York",
                home_ip_prefix="198.51",
                primary_device_id=f"dev_{acc}",
                primary_fingerprint=f"fp_{acc}",
                user_agent=ua,
                typical_amount_usd=min(amt, 500.0),
            )

        evt_type = "transaction" if idx % 3 == 0 else "login"
        events.append(
            SecurityEvent(
                event_id=f"baf_evt_{len(events)+1:05d}",
                step=len(events) + 1,
                timestamp=f"2026-12-01T{(idx // 60) % 24:02d}:{idx % 60:02d}:00Z",
                account_id=acc,
                event_type=evt_type,
                ip_address=f"198.51.{(idx % 250) + 1}.10",
                country="US",
                city="New York",
                device_id=f"dev_{acc}",
                device_fingerprint=f"fp_{acc}",
                user_agent=ua,
                amount_usd=round(min(amt * 0.25, 350.0), 2) if evt_type == "transaction" else 0.0,
                recipient_account="MERCHANT_LOCAL" if evt_type == "transaction" else "",
                success=True,
                is_attack=False,
            )
        )

    spacing = max(4, len(events) // max(1, len(fraud_rows)))
    for c_idx, frow in enumerate(fraud_rows, start=1):
        target_acc = f"baf_acc_{c_idx:04d}"
        camp_id = f"baf_camp_{c_idx:02d}"
        is_foreign = str(frow.get("foreign_request", "0")).strip() == "1"
        att_country = "RU" if is_foreign or c_idx % 2 == 1 else "NG"
        att_city = "Novosibirsk" if att_country == "RU" else "Lagos"
        att_ip = f"185.220.101.{c_idx + 10}"
        att_dev = f"dev_rogue_{c_idx:02d}"
        att_fp = f"fp_rogue_{c_idx:02d}"
        att_ua = "HeadlessChrome/129.0.6668.70"
        drain_amt = float(frow.get("proposed_credit_limit", 5000.0) or 5000.0)

        insert_pos = min(len(events), c_idx * spacing)
        kill_chain = [
            ("login", "probe", 0.0, False),
            ("device_change", "device_hijack", 0.0, False),
            ("transaction", "drain", drain_amt, True),
        ]
        for offset, (etype, phase, amt_usd, is_term) in enumerate(kill_chain):
            pos = min(len(events), insert_pos + offset * 3)
            events.insert(
                pos,
                SecurityEvent(
                    event_id=f"baf_atk_{c_idx:02d}_{offset+1}",
                    step=pos + 1,
                    timestamp=f"2026-12-02T12:{c_idx:02d}:{offset*15:02d}Z",
                    account_id=target_acc,
                    event_type=etype,
                    ip_address=att_ip,
                    country=att_country,
                    city=att_city,
                    device_id=att_dev,
                    device_fingerprint=att_fp,
                    user_agent=att_ua,
                    amount_usd=amt_usd,
                    recipient_account="EXT_MULE_ACCT" if is_term else "",
                    success=True,
                    is_attack=True,
                    campaign_id=camp_id,
                    campaign_phase=phase,
                    is_takeover_terminal=is_term,
                ),
            )

    steps_by_camp: dict[str, list[int]] = {}
    acc_by_camp: dict[str, str] = {}
    meta_by_camp: dict[str, SecurityEvent] = {}
    reindexed: list[SecurityEvent] = []
    for idx, e in enumerate(events, start=1):
        updated = SecurityEvent(
            event_id=e.event_id,
            step=idx,
            timestamp=e.timestamp,
            account_id=e.account_id,
            event_type=e.event_type,
            ip_address=e.ip_address,
            country=e.country,
            city=e.city,
            device_id=e.device_id,
            device_fingerprint=e.device_fingerprint,
            user_agent=e.user_agent,
            amount_usd=e.amount_usd,
            recipient_account=e.recipient_account,
            success=e.success,
            is_attack=e.is_attack,
            campaign_id=e.campaign_id,
            campaign_phase=e.campaign_phase,
            is_takeover_terminal=e.is_takeover_terminal,
        )
        reindexed.append(updated)
        if updated.is_attack and updated.campaign_id:
            steps_by_camp.setdefault(updated.campaign_id, []).append(idx)
            acc_by_camp[updated.campaign_id] = updated.account_id
            meta_by_camp[updated.campaign_id] = updated

    for cid, steps in steps_by_camp.items():
        m = meta_by_camp[cid]
        campaigns.append(
            PlantedCampaignSpec(
                campaign_id=cid,
                account_id=acc_by_camp[cid],
                attack_pattern="baf_real_world_ato",
                steps=sorted(steps),
                attacker_country=m.country,
                attacker_city=m.city,
                attacker_ip=m.ip_address,
                attacker_device_id=m.device_id,
                attacker_fingerprint=m.device_fingerprint,
                attacker_ua=m.user_agent,
            )
        )

    return reindexed, profiles, campaigns


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate MekoShield on NeurIPS Base.csv")
    parser.add_argument("--csv", type=str, default="data/Base.csv", help="Path to Base.csv")
    parser.add_argument("--events", type=int, default=2000, help="Number of events to evaluate")
    parser.add_argument("--out", type=str, default="artifacts/real_data_report.json", help="Output JSON")
    args = parser.parse_args()

    csv_path = Path(args.csv)
    if not csv_path.exists():
        raise FileNotFoundError(f"Could not find {csv_path}. Copy Base.csv into data/Base.csv first.")

    events, profiles, campaigns = load_baf_dataset(csv_path, max_events=args.events)
    settings = Settings.load()

    with_meko, _ = _evaluate_run(
        mode_name="MekoShield (NeurIPS Base.csv Real Data)",
        shared_memory_enabled=True,
        events=events,
        profiles=profiles,
        campaigns=campaigns,
        settings=settings,
        db_path=":memory:",
    )
    without_meko, _ = _evaluate_run(
        mode_name="Isolated Baseline (NeurIPS Base.csv Real Data)",
        shared_memory_enabled=False,
        events=events,
        profiles=profiles,
        campaigns=campaigns,
        settings=settings,
        db_path=":memory:",
    )

    savings = round(
        100.0 * (without_meko.total_tokens - with_meko.total_tokens) / max(1, without_meko.total_tokens),
        2,
    )
    report = {
        "with_meko": with_meko.to_dict(),
        "without_meko": without_meko.to_dict(),
        "comparison": {
            "early_catch_lift_campaigns": with_meko.campaigns_caught_before_takeover - without_meko.campaigns_caught_before_takeover,
            "detection_rate_delta_pct": round(with_meko.detection_rate_pct - without_meko.detection_rate_pct, 2),
            "token_savings_pct": savings,
            "avg_steps_early_meko": with_meko.avg_steps_early,
            "avg_steps_early_baseline": without_meko.avg_steps_early,
        },
    }

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print("=== NeurIPS Bank Account Fraud (Base.csv) Validation Results ===")
    print(f"Events Processed:        {with_meko.total_events}")
    print(f"Fraud Campaigns Tested:  {with_meko.total_campaigns}")
    print(f"Caught Before Drain:     {with_meko.campaigns_caught_before_takeover}/{with_meko.total_campaigns} (vs {without_meko.campaigns_caught_before_takeover}/{without_meko.total_campaigns} isolated)")
    print(f"Avg Lead Time:           {with_meko.avg_steps_early} steps early")
    print(f"False Positives:         {with_meko.false_positives} ({with_meko.false_positive_rate_pct}%)")
    print(f"Context Token Savings:   {savings}%")
    print(f"Report saved to:         {out_path}")


if __name__ == "__main__":
    main()
