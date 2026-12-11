"""Zero-dependency interactive MekoShield SOC and Decision Trace Explorer."""

from __future__ import annotations

import argparse
import csv
import html
import io
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

from mekoshield.config import Settings
from mekoshield.data_generator import AccountProfile, PlantedCampaignSpec
from mekoshield.models import SecurityEvent
from mekoshield.runner import _evaluate_run, run_ab_benchmark

def _evaluate_uploaded_csv(csv_text: str, settings: Settings) -> dict[str, Any]:
    """Parse an uploaded CSV (either standard MekoShield schema or NeurIPS Base.csv) and run A/B eval."""
    reader = csv.DictReader(io.StringIO(csv_text))
    raw_rows = list(reader)
    if not raw_rows:
        raise ValueError("Uploaded CSV is empty.")

    # Detect NeurIPS Base.csv schema ('fraud_bool' column) vs standard event log schema
    if "fraud_bool" in raw_rows[0]:
        benign_rows = [r for r in raw_rows if str(r.get("fraud_bool", "0")).strip() != "1"][:1946]
        fraud_rows = [r for r in raw_rows if str(r.get("fraud_bool", "0")).strip() == "1"][:18]
        events: list[SecurityEvent] = []
        profiles: dict[str, AccountProfile] = {}

        for idx, row in enumerate(benign_rows, start=1):
            acc = f"up_acc_{idx:04d}"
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
                    event_id=f"up_evt_{idx:05d}",
                    step=idx,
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
            target_acc = f"up_acc_{c_idx:04d}"
            camp_id = f"up_camp_{c_idx:02d}"
            is_foreign = str(frow.get("foreign_request", "0")).strip() == "1"
            att_country = "RU" if is_foreign or c_idx % 2 == 1 else "NG"
            att_city = "Novosibirsk" if att_country == "RU" else "Lagos"
            att_ip = f"185.220.101.{c_idx + 10}"
            att_dev = f"dev_rogue_{c_idx:02d}"
            att_fp = f"fp_rogue_{c_idx:02d}"
            att_ua = "HeadlessChrome/129.0.6668.70"
            drain_amt = float(frow.get("proposed_credit_limit", 5000.0) or 5000.0)

            insert_pos = min(len(events), c_idx * spacing)
            for offset, (etype, phase, amt_usd, is_term) in enumerate(
                [("login", "probe", 0.0, False), ("device_change", "device_hijack", 0.0, False), ("transaction", "drain", drain_amt, True)]
            ):
                pos = min(len(events), insert_pos + offset * 3)
                events.insert(
                    pos,
                    SecurityEvent(
                        event_id=f"up_atk_{c_idx:02d}_{offset+1}",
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
    else:
        events = []
        profiles = {}
        for idx, row in enumerate(raw_rows[:2000], start=1):
            acc = row.get("account_id") or row.get("user_id") or f"acc_{idx:04d}"
            country = row.get("country", "US")
            city = row.get("city", "New York")
            dev_id = row.get("device_id", f"dev_{acc}")
            fp = row.get("device_fingerprint", f"fp_{acc}")
            is_attack = str(row.get("is_attack", "false")).lower() in {"1", "true", "yes"}
            if acc not in profiles and not is_attack:
                ip_addr = row.get("ip_address", "198.51.100.10")
                profiles[acc] = AccountProfile(
                    account_id=acc,
                    home_country=country,
                    home_city=city,
                    home_ip_prefix=".".join(ip_addr.split(".")[:2]) if "." in ip_addr else ip_addr,
                    primary_device_id=dev_id,
                    primary_fingerprint=fp,
                    user_agent=row.get("user_agent", "Mozilla/5.0"),
                    typical_amount_usd=max(50.0, float(row.get("amount_usd", 100.0) or 100.0)),
                )
            events.append(
                SecurityEvent(
                    event_id=row.get("event_id") or f"up_evt_{idx:05d}",
                    step=idx,
                    timestamp=row.get("timestamp", f"2026-12-01T00:{idx % 60:02d}:00Z"),
                    account_id=acc,
                    event_type=row.get("event_type", "login"),
                    ip_address=row.get("ip_address", "198.51.100.10"),
                    country=country,
                    city=city,
                    device_id=dev_id,
                    device_fingerprint=fp,
                    user_agent=row.get("user_agent", "Mozilla/5.0"),
                    amount_usd=float(row.get("amount_usd", 0.0) or 0.0),
                    recipient_account=row.get("recipient_account", ""),
                    success=str(row.get("success", "true")).lower() in {"1", "true", "yes"},
                    is_attack=is_attack,
                    campaign_id=row.get("campaign_id", ""),
                    campaign_phase=row.get("campaign_phase", ""),
                    is_takeover_terminal=str(row.get("is_takeover_terminal", "false")).lower() in {"1", "true", "yes"},
                )
            )

    # Re-index sequential steps & collect campaigns
    reindexed: list[SecurityEvent] = []
    steps_by_camp: dict[str, list[int]] = {}
    acc_by_camp: dict[str, str] = {}
    meta_by_camp: dict[str, SecurityEvent] = {}
    for idx, e in enumerate(events, start=1):
        u = SecurityEvent(
            event_id=e.event_id, step=idx, timestamp=e.timestamp, account_id=e.account_id,
            event_type=e.event_type, ip_address=e.ip_address, country=e.country, city=e.city,
            device_id=e.device_id, device_fingerprint=e.device_fingerprint, user_agent=e.user_agent,
            amount_usd=e.amount_usd, recipient_account=e.recipient_account, success=e.success,
            is_attack=e.is_attack, campaign_id=e.campaign_id, campaign_phase=e.campaign_phase,
            is_takeover_terminal=e.is_takeover_terminal,
        )
        reindexed.append(u)
        if u.is_attack and u.campaign_id:
            steps_by_camp.setdefault(u.campaign_id, []).append(idx)
            acc_by_camp[u.campaign_id] = u.account_id
            meta_by_camp[u.campaign_id] = u

    campaigns = [
        PlantedCampaignSpec(
            campaign_id=cid, account_id=acc_by_camp[cid], attack_pattern="uploaded_csv_ato",
            steps=sorted(steps), attacker_country=meta_by_camp[cid].country,
            attacker_city=meta_by_camp[cid].city, attacker_ip=meta_by_camp[cid].ip_address,
            attacker_device_id=meta_by_camp[cid].device_id,
            attacker_fingerprint=meta_by_camp[cid].device_fingerprint,
            attacker_ua=meta_by_camp[cid].user_agent,
        )
        for cid, steps in steps_by_camp.items()
    ]

    with_meko, _ = _evaluate_run("MekoShield (Uploaded CSV)", True, reindexed, profiles, campaigns, settings, ":memory:")
    without_meko, _ = _evaluate_run("Isolated Baseline (Uploaded CSV)", False, reindexed, profiles, campaigns, settings, ":memory:")
    savings = round(100.0 * (without_meko.total_tokens - with_meko.total_tokens) / max(1, without_meko.total_tokens), 2)

    return {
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

