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

from mekoshield.agents.graph_agent import FraudGraphAgent
from mekoshield.attack_dna import AttackDNA, AttackDNAMatcher
from mekoshield.config import Settings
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
    lines = csv_text.splitlines()
    if len(lines) > 2501:
        csv_text = "\n".join(lines[:2501])
    rows = list(csv.DictReader(io.StringIO(csv_text)))
    if not rows:
        raise ValueError("Uploaded CSV file is empty.")
    events: list[SecurityEvent] = []
    profiles: dict[str, AccountProfile] = {}
    if "fraud_bool" in rows[0]:
        benign = [r for r in rows if str(r.get("fraud_bool", "0")).strip() != "1"][:1946]
        frauds = [r for r in rows if str(r.get("fraud_bool", "0")).strip() == "1"][:18]
        for idx, r in enumerate(benign, start=1):
            acc = f"up_acc_{idx:04d}"
            ua = "HeadlessChrome/129.0" if r.get("device_os") == "other" else f"Mozilla/5.0 ({r.get('device_os', 'windows')})"
            amt = float(r.get("proposed_credit_limit", 200.0) or 200.0)
            profiles[acc] = AccountProfile(acc, "US", "New York", "198.51", f"dev_{acc}", f"fp_{acc}", ua, min(amt, 500.0))
            et = "transaction" if idx % 3 == 0 else "login"
            events.append(SecurityEvent(f"up_{idx}", idx, "2026-12-01T00:00:00Z", acc, et, "198.51.1.10", "US", "New York", f"dev_{acc}", f"fp_{acc}", ua, round(min(amt * 0.25, 350.0), 2) if et == "transaction" else 0.0, "MERCHANT" if et == "transaction" else "", True, False))
        sp = max(4, len(events) // max(1, len(frauds)))
        for c_i, fr in enumerate(frauds, start=1):
            acc, cid = f"up_acc_{c_i:04d}", f"up_camp_{c_i:02d}"
            ctry = "RU" if str(fr.get("foreign_request", "0")).strip() == "1" or c_i % 2 == 1 else "NG"
            amt = float(fr.get("proposed_credit_limit", 5000.0) or 5000.0)
            ins = min(len(events), c_i * sp)
            for off, (et, ph, a, term) in enumerate([("login", "probe", 0.0, False), ("device_change", "device_hijack", 0.0, False), ("transaction", "drain", amt, True)]):
                pos = min(len(events), ins + off * 3)
                events.insert(pos, SecurityEvent(f"atk_{c_i}_{off}", pos + 1, "2026-12-02T12:00:00Z", acc, et, f"185.220.101.{c_i+10}", ctry, "Novosibirsk", f"dev_rogue_{c_i:02d}", f"fp_rogue_{c_i:02d}", "HeadlessChrome/129.0.6668.70", a, "EXT_MULE" if term else "", True, True, cid, ph, term))
    else:
        for idx, r in enumerate(rows[:2000], start=1):
            acc = r.get("account_id") or r.get("user_id") or f"acc_{idx:04d}"
            ctry, city = r.get("country", "US"), r.get("city", "New York")
            dev, fp = r.get("device_id", f"dev_{acc}"), r.get("device_fingerprint", f"fp_{acc}")
            is_atk = str(r.get("is_attack", "false")).lower() in {"1", "true", "yes"}
            if acc not in profiles and not is_atk:
                profiles[acc] = AccountProfile(acc, ctry, city, "198.51", dev, fp, r.get("user_agent", "Mozilla/5.0"), max(50.0, float(r.get("amount_usd", 100.0) or 100.0)))
            events.append(SecurityEvent(r.get("event_id") or f"up_{idx}", idx, r.get("timestamp", "2026-12-01T00:00:00Z"), acc, r.get("event_type", "login"), r.get("ip_address", "198.51.1.10"), ctry, city, dev, fp, r.get("user_agent", "Mozilla/5.0"), float(r.get("amount_usd", 0.0) or 0.0), r.get("recipient_account", ""), True, is_atk, r.get("campaign_id", ""), r.get("campaign_phase", ""), str(r.get("is_takeover_terminal", "false")).lower() in {"1", "true", "yes"}))
    reidx, s_camp, a_camp, m_camp = [], {}, {}, {}
    for idx, e in enumerate(events, start=1):
        u = SecurityEvent(e.event_id, idx, e.timestamp, e.account_id, e.event_type, e.ip_address, e.country, e.city, e.device_id, e.device_fingerprint, e.user_agent, e.amount_usd, e.recipient_account, e.success, e.is_attack, e.campaign_id, e.campaign_phase, e.is_takeover_terminal)
        reidx.append(u)
        if u.is_attack and u.campaign_id:
            s_camp.setdefault(u.campaign_id, []).append(idx)
            a_camp[u.campaign_id], m_camp[u.campaign_id] = u.account_id, u
    camps = [PlantedCampaignSpec(c, a_camp[c], "uploaded_csv_ato", sorted(st), m_camp[c].country, m_camp[c].city, m_camp[c].ip_address, m_camp[c].device_id, m_camp[c].device_fingerprint, m_camp[c].user_agent) for c, st in s_camp.items()]
    wm, _ = _evaluate_run("MekoShield (Uploaded CSV)", True, reidx, profiles, camps, settings, ":memory:")
    wo, _ = _evaluate_run("Isolated Baseline (Uploaded CSV)", False, reidx, profiles, camps, settings, ":memory:")
    sav = round(100.0 * (wo.total_tokens - wm.total_tokens) / max(1, wo.total_tokens), 2)
    return {"with_meko": wm.to_dict(), "without_meko": wo.to_dict(), "comparison": {"early_catch_lift_campaigns": wm.campaigns_caught_before_takeover - wo.campaigns_caught_before_takeover, "detection_rate_delta_pct": round(wm.detection_rate_pct - wo.detection_rate_pct, 2), "token_savings_pct": sav, "avg_steps_early_meko": wm.avg_steps_early, "avg_steps_early_baseline": wo.avg_steps_early}}


def _render_governed_panel() -> str:
    obs = _INTEL_STORE.raw_signals[_DAY1_OBS.memory_id]
    confirmed_list = list(_INTEL_STORE.confirmed_intel.values())

    badge_map = {
        "UNVERIFIED": '<span class="pill warn">UNVERIFIED (Quarantined in Raw Signals)</span>',
        "UNDER_INVESTIGATION": '<span class="pill warn">UNDER_INVESTIGATION (Corroborating Evidence)</span>',
        "CONFIRMED": '<span class="pill good">CONFIRMED (Promoted to Confirmed Intel)</span>',
        "REJECTED": '<span class="pill bad">REJECTED (Blocked from Promotion)</span>',
        "EXPIRED": '<span class="pill bad">EXPIRED (TTL Review Required)</span>',
    }
    status_badge = badge_map.get(obs.status, f'<span class="pill warn">{html.escape(obs.status)}</span>')

    intel_info = (
        f"<strong>{html.escape(confirmed_list[0].memory_id)}</strong> &middot; "
        f"Status: <span class='pill good'>{html.escape(confirmed_list[0].status)}</span> &middot; "
        f"Approved By: <code>{html.escape(confirmed_list[0].approved_by)}</code><br/>"
        f"<span style='font-size:11px;color:var(--muted);'>Datapack: <code>{html.escape(confirmed_list[0].datapack)}</code> | "
        f"Confidence: <strong>{confirmed_list[0].confidence}</strong> | "
        f"Expires: <code>{html.escape(confirmed_list[0].expires_at[:19])}Z</code> | "
        f"Evidence: <code>{html.escape(', '.join(confirmed_list[0].evidence_refs))}</code></span>"
        if confirmed_list
        else "<span style='color:var(--muted);'>Empty — UNVERIFIED, UNDER_INVESTIGATION, REJECTED, and EXPIRED records NEVER enter Confirmed Intel.</span>"
    )

    audit_rows = "".join(
        f"<tr><td><code>{html.escape(a.timestamp[11:19])}Z</code></td>"
        f"<td><code>{html.escape(a.from_state)}</code> &rarr; <strong>{html.escape(a.to_state)}</strong></td>"
        f"<td><code>{html.escape(a.actor)}</code></td>"
        f"<td><code>{html.escape(', '.join(a.evidence_refs))}</code></td>"
        f"<td>{html.escape(a.reason)}</td></tr>"
        for a in obs.audit_history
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
        '<div class="card" style="border-color:rgba(34,197,94,0.45);margin-bottom:16px;">'
        '<h2 style="margin:0 0 6px 0;font-size:16px;">Anti-Poisoning Collective Memory Governance (4-State Lifecycle)</h2>'
        '<div style="color:var(--muted);font-size:12px;margin-bottom:12px;">Protects Meko memory from adversarial data poisoning: <code>UNVERIFIED</code> &rarr; <code>UNDER_INVESTIGATION</code> &rarr; <code>CONFIRMED</code> / <code>REJECTED</code> &rarr; <code>EXPIRED</code>.</div>'
        '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:12px;font-size:13px;">'
        f'<div style="background:#0d1328;border:1px solid var(--border);border-radius:8px;padding:12px;">'
        f'<div style="color:var(--muted);font-size:11px;text-transform:uppercase;">1. Day 1 Observation (<code>{html.escape(obs.datapack)}</code>)</div>'
        f'<div style="margin-top:6px;"><strong>{html.escape(obs.memory_id)}</strong> &middot; {status_badge}</div>'
        f'<div style="margin-top:6px;font-size:12px;">{html.escape(obs.summary)}</div>'
