"""Zero-dependency interactive MekoShield SOC and Decision Trace Explorer."""

from __future__ import annotations

import argparse
import html
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

from mekoshield.agents.graph_agent import FraudGraphAgent
from mekoshield.attack_dna import AttackDNA, AttackDNAMatcher
from mekoshield.config import Settings
from mekoshield.csv_mapper import normalize_uploaded_csv
from mekoshield.data_generator import AccountProfile, PlantedCampaignSpec
from mekoshield.governed_intel import GovernedIntelStore
from mekoshield.investigation_timeline import BehavioralFinding, EvidenceTimelineBuilder
from mekoshield.models import SecurityEvent
from mekoshield.runner import _evaluate_run, run_ab_benchmark

_INTEL_STORE = GovernedIntelStore()
_DAY1_OBS = _INTEL_STORE.record_blocked_observation(
    account_id="acc_1071 (Account A)",
    entity_keys=["dev_rogue_01", "fp_rogue_01", "185.220.101.14"],
    signal_type="headless_foreign_takeover",
    summary="Foreign login (RU/Novosibirsk) + HeadlessChrome/129.0 takeover attempt on Account A",
    confidence=0.94,
    evidence_refs=["tr_2f0a395a9403", "evt_45"],
)
_DAY2_RESULT: dict[str, Any] | None = None


def evaluate_uploaded_csv(csv_text: str, settings: Settings) -> dict[str, Any]:
    normalized_rows = normalize_uploaded_csv(csv_text, max_events=2000)
    if not normalized_rows:
        raise ValueError("Uploaded CSV file is empty or unreadable.")

    reidx: list[SecurityEvent] = []
    profiles: dict[str, AccountProfile] = {}
    s_camp: dict[str, list[int]] = {}
    a_camp: dict[str, str] = {}
    m_camp: dict[str, SecurityEvent] = {}

    for idx, r in enumerate(normalized_rows, start=1):
        acc = str(r["account_id"])
        ctry = str(r["country"])
        city = str(r["city"])
        dev = str(r["device_id"])
        fp = str(r["device_fingerprint"])
        ua = str(r["user_agent"])
        amt = float(r["amount_usd"])
        is_atk = bool(r["is_attack"])

        if acc not in profiles and not is_atk:
            profiles[acc] = AccountProfile(
                acc, ctry, city, "198.51", dev, fp, ua, max(350.0, amt * 1.5)
            )

        u = SecurityEvent(
            str(r["event_id"]),
            idx,
            str(r["timestamp"]),
            acc,
            str(r["event_type"]),
            str(r["ip_address"]),
            ctry,
            city,
            dev,
            fp,
            ua,
            amt,
            str(r["recipient_account"]),
            bool(r["success"]),
            is_atk,
            str(r["campaign_id"]),
            str(r["campaign_phase"]),
            bool(r["is_takeover_terminal"]),
        )
        reidx.append(u)
        if u.is_attack and u.campaign_id:
            s_camp.setdefault(u.campaign_id, []).append(idx)
            a_camp[u.campaign_id] = u.account_id
            m_camp[u.campaign_id] = u

    camps = [
        PlantedCampaignSpec(
            c,
            a_camp[c],
            "uploaded_csv_ato",
            sorted(st),
            m_camp[c].country,
            m_camp[c].city,
            m_camp[c].ip_address,
            m_camp[c].device_id,
            m_camp[c].device_fingerprint,
            m_camp[c].user_agent,
        )
        for c, st in s_camp.items()
    ]
    wm, _ = _evaluate_run("MekoShield (Uploaded CSV)", True, reidx, profiles, camps, settings, ":memory:")
    wo, _ = _evaluate_run("Isolated Baseline (Uploaded CSV)", False, reidx, profiles, camps, settings, ":memory:")
    sav = round(100.0 * (wo.total_tokens - wm.total_tokens) / max(1, wo.total_tokens), 2)
    return {
        "with_meko": wm.to_dict(),
        "without_meko": wo.to_dict(),
        "comparison": {
            "early_catch_lift_campaigns": wm.campaigns_caught_before_takeover - wo.campaigns_caught_before_takeover,
            "detection_rate_delta_pct": round(wm.detection_rate_pct - wo.detection_rate_pct, 2),
            "token_savings_pct": sav,
            "avg_steps_early_meko": wm.avg_steps_early,
            "avg_steps_early_baseline": wo.avg_steps_early,
        },
    }


def _render_governed_panel() -> str:
    obs = _INTEL_STORE.raw_signals[_DAY1_OBS.memory_id]
    confirmed_list = list(_INTEL_STORE.confirmed_intel.values())
    status_badge = (
        '<span class="pill warn">blocked_pending_review (Raw Signals Datapack ONLY)</span>'
        if obs.status == "blocked_pending_review"
        else (
            '<span class="pill good">confirmed_fraud (Promoted to Confirmed Intel Datapack)</span>'
            if obs.status == "verified_and_promoted"
            else '<span class="pill bad">dismissed_false_positive (Not Promoted)</span>'
        )
    )
    intel_info = (
        f"<strong>{html.escape(confirmed_list[0].memory_id)}</strong> &middot; "
        f"Datapack: <code>{html.escape(confirmed_list[0].datapack)}</code> &middot; "
        f"Confidence: <strong>{confirmed_list[0].confidence}</strong> &middot; "
        f"Expires: <code>{html.escape(confirmed_list[0].expires_at[:19])}Z</code> &middot; "
        f"Evidence: <code>{html.escape(', '.join(confirmed_list[0].evidence_refs))}</code>"
        if confirmed_list
        else "<span style='color:var(--muted);'>Empty — Blocked events NEVER auto-promote until an analyst verifies fraud.</span>"
    )
    day2_html = ""
    if _DAY2_RESULT is not None:
        act = _DAY2_RESULT["action"]
        p_cls = "bad" if act == "BLOCK_AND_CONTAIN" else "good"
        day2_html = (
            f'<div class="copilot" style="margin-top:10px;">'
            f'<strong>Day 2 Account B Evaluation (<code>acc_2088</code> using <code>dev_rogue_01</code>):</strong> '
            f'<span class="pill {p_cls}">{html.escape(act)}</span> '
            f'(Base Risk: {_DAY2_RESULT["base_risk_score"]} &rarr; Final Risk: <strong>{_DAY2_RESULT["final_risk_score"]}</strong>)<br/>'
            f'<span style="font-size:12px;">{html.escape(_DAY2_RESULT["reason"])}</span></div>'
        )

    return (
        '<div class="card" style="border-color:rgba(34,197,94,0.45);">'
        '<h2 style="margin:0 0 6px 0;font-size:16px;">Cross-Account Collective Intelligence (Two-Datapack Governance Demo)</h2>'
        '<div style="color:var(--muted);font-size:12px;margin-bottom:12px;">Rule: A blocked transaction is stored in <code>mekoshield-raw-signals</code> and NEVER auto-confirmed until analyst verification promotes it to <code>mekoshield-confirmed-intel</code>.</div>'
        '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:12px;font-size:13px;">'
        f'<div style="background:#0d1328;border:1px solid var(--border);border-radius:8px;padding:12px;">'
        f'<div style="color:var(--muted);font-size:11px;text-transform:uppercase;">1. Day 1 Raw Observation (<code>{html.escape(obs.datapack)}</code>)</div>'
        f'<div style="margin-top:6px;"><strong>{html.escape(obs.memory_id)}</strong> &middot; {status_badge}</div>'
        f'<div style="margin-top:6px;font-size:12px;">{html.escape(obs.summary)}</div>'
        f'<div style="margin-top:4px;font-size:11px;color:var(--muted);">Confidence: {obs.confidence} | Evidence: {", ".join(obs.evidence_refs)} | TTL Expires: {obs.expires_at[:10]}</div></div>'
        f'<div style="background:#0d1328;border:1px solid var(--border);border-radius:8px;padding:12px;">'
        f'<div style="color:var(--muted);font-size:11px;text-transform:uppercase;">2. Confirmed Intelligence (<code>mekoshield-confirmed-intel</code>)</div>'
        f'<div style="margin-top:6px;font-size:12px;">{intel_info}</div></div>'
        '</div>'
        '<div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:12px;">'
        '<a href="/?gov=verify" style="background:#22c55e;color:#06101f;padding:7px 14px;border-radius:8px;text-decoration:none;font-weight:600;font-size:12px;">Step 1: Verify Fraud &amp; Promote to Confirmed Intel</a>'
        '<a href="/?gov=day2" style="background:#38bdf8;color:#06101f;padding:7px 14px;border-radius:8px;text-decoration:none;font-weight:600;font-size:12px;">Step 2: Simulate Day 2 Login on Account B (Same Device)</a>'
        '<a href="/?gov=dismiss" style="background:#ef4444;color:#ffffff;padding:7px 14px;border-radius:8px;text-decoration:none;font-weight:600;font-size:12px;">Test Guardrail: Dismiss as False Positive</a>'
        '<a href="/?gov=reset" style="background:#1e293b;color:#e6ecff;padding:7px 14px;border-radius:8px;text-decoration:none;font-size:12px;">Reset Demo</a>'
        '</div>'
        f'{day2_html}</div>'
    )


def _render_advanced_intelligence_panel() -> str:
    # 1. Build live NetworkX Fraud Ring across 3 accounts
    g_agent = FraudGraphAgent()
    g_agent.ingest_event(SecurityEvent("EVT-101", 1, "2026-12-01T10:00:00Z", "acc_1071", "transaction", "185.220.101.14", "RU", "Novosibirsk", "dev_rogue_01", "fp_01", "HeadlessChrome/129.0", 9500.0, "EXT_MULE_88", True, True), is_suspicious=True)
    g_agent.ingest_event(SecurityEvent("EVT-149", 2, "2026-12-01T11:20:00Z", "acc_1068", "login", "185.220.101.14", "RU", "Novosibirsk", "dev_rogue_01", "fp_01", "HeadlessChrome/129.0", 0.0, "", True, False), is_suspicious=False)
    g_find = g_agent.ingest_event(SecurityEvent("EVT-205", 3, "2026-12-02T09:10:00Z", "acc_2088", "transaction", "198.51.100.40", "US", "Chicago", "dev_home_2088", "fp_2088", "Mozilla/5.0", 4200.0, "EXT_MULE_88", True, False), is_suspicious=False)

    # 2. Register Confirmed Attack DNA CAM-001 & match rotated attacker behavior
    dna_matcher = AttackDNAMatcher()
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
