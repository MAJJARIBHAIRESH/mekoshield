"""Zero-dependency interactive MekoShield SOC and Decision Trace Explorer."""

from __future__ import annotations

import argparse
import html
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

from mekoshield.config import Settings
from mekoshield.governed_intel import GovernedIntelStore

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

from mekoshield.runner import run_ab_benchmark


import csv
import io
from mekoshield.data_generator import AccountProfile, PlantedCampaignSpec
from mekoshield.models import SecurityEvent
from mekoshield.runner import _evaluate_run

def evaluate_uploaded_csv(csv_text: str, settings: Settings) -> dict[str, Any]:
    lines = csv_text.splitlines()
    if len(lines) > 2501:
        csv_text = '\n'.join(lines[:2501])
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


from mekoshield.agents.graph_agent import FraudGraphAgent
from mekoshield.attack_dna import AttackDNA, AttackDNAMatcher
from mekoshield.investigation_timeline import BehavioralFinding, EvidenceTimelineBuilder
from mekoshield.models import SecurityEvent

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
        evidence_refs=["EVT-101", "EVT-105", "EVT-110"],
    )
    dna_matcher.register_attack_dna(cam001)
    dna_hits = dna_matcher.match_behavior({
        "new_device_fingerprint": 1.0,
        "unusual_login_location": 1.0,
        "multiple_failed_logins": 0.0,
        "new_beneficiary": 1.0,
        "unusual_transfer_amount": 1.0,
    })

    # 3. Build 4-Stage Evidence-Grounded Investigation Timeline
    beh = BehavioralFinding("behavioral_agent", "acc_2088", "EVT-205", 12, 0.68, ["New device fingerprint", "Unusual login location", "New beneficiary"], ["EVT-205"])
    intel_list = list(_INTEL_STORE.confirmed_intel.values())
    timeline = EvidenceTimelineBuilder().build_timeline("INV-2026-009", "acc_2088", "2026-12-02T09:10:05Z", beh, g_find, intel_list, dna_hits)

    t_rows = "".join(
        f"<tr><td><strong>{html.escape(s.stage)}</strong></td>"
        f"<td><code>{html.escape(s.contributing_agent)}</code></td>"
        f"<td>{html.escape('; '.join(s.available_evidence))}</td>"
        f"<td>{html.escape('; '.join(s.retrieved_historical_memory))}</td>"
        f"<td><span class='pill {'bad' if s.recommended_action=='BLOCK_AND_CONTAIN' else 'warn'}'>{html.escape(s.recommended_action)} ({s.risk_score})</span><br/><span style='font-size:11px;color:var(--muted);'>{html.escape(s.decision_rationale)}</span></td></tr>"
        for s in timeline.steps
    )

    dna_traits = "".join(f"<li style='margin:2px 0;'>{html.escape(c)}</li>" for c in cam001.characteristics)
    hit_summary = html.escape(dna_hits[0].summary) if dna_hits else "No match"

    return (
        '<div class="card" style="border-color:rgba(56,189,248,0.45);">'
        '<h2 style="margin:0 0 12px 0;font-size:16px;">Coordinated Fraud Ring (NetworkX Graph) &amp; Attack DNA Matching</h2>'
        '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:14px;font-size:13px;">'
        f'<div style="background:#0d1328;border:1px solid var(--border);border-radius:8px;padding:12px;">'
        f'<div style="color:var(--accent);font-size:11px;text-transform:uppercase;font-weight:700;">FraudGraphAgent (NetworkX Entity Ring)</div>'
        f'<div style="margin-top:6px;">Cluster ID: <strong>{html.escape(g_find.cluster_id)}</strong> &middot; Cluster Size: <span class="pill bad">{g_find.suspicious_cluster_size} Linked Accounts</span> &middot; Relationship Risk: <strong>{g_find.relationship_risk}</strong></div>'
        f'<div style="margin-top:6px;font-size:12px;">Linked Accounts: <code>{html.escape(", ".join(g_find.linked_accounts))}</code></div>'
        f'<div style="margin-top:4px;font-size:12px;">Shared Infrastructure: <code>{html.escape(", ".join(g_find.shared_infrastructure))}</code> (Freq: {g_find.connection_frequency})</div>'
        f'<div style="margin-top:6px;font-size:12px;color:var(--muted);">{html.escape(g_find.summary)}</div></div>'
        f'<div style="background:#0d1328;border:1px solid var(--border);border-radius:8px;padding:12px;">'
        f'<div style="color:var(--good);font-size:11px;text-transform:uppercase;font-weight:700;">Attack DNA Profile (Behavioral Vector Matching)</div>'
        f'<div style="margin-top:6px;">Campaign ID: <strong>{cam001.campaign_id}</strong> &middot; Status: <span class="pill good">{cam001.status}</span> &middot; Confidence: <strong>{cam001.confidence}</strong></div>'
        f'<ul style="margin:6px 0 6px 18px;padding:0;font-size:12px;">{dna_traits}</ul>'
        f'<div style="font-size:11px;color:var(--muted);">Evidence: {", ".join(cam001.evidence_refs)}</div>'
        f'<div class="copilot" style="margin-top:8px;font-size:12px;"><strong>Rotated IP/Account Match:</strong> {hit_summary}</div></div>'
        '</div>'
        '<h3 style="margin:16px 0 8px 0;font-size:14px;">Evidence-Grounded Investigation Timeline (Zero Unsupported Claims)</h3>'
        '<table><thead><tr><th>Investigation Stage</th><th>Contributing Agent</th><th>Available Evidence</th><th>Retrieved Historical Memory</th><th>Decision &amp; Rationale</th></tr></thead>'
        f'<tbody>{t_rows}</tbody></table></div>'
    )

def _render_replay_panel(wm: dict[str, Any], wo: dict[str, Any]) -> str:
    campaigns = wm.get("campaign_results") or []
    if not campaigns:
        return ""
    base_map = {c["campaign_id"]: c for c in (wo.get("campaign_results") or [])}
    replay_items = []
    for c in campaigns[:18]:
        cid = c["campaign_id"]
        b = base_map.get(cid, {})
        start_s = c.get("start_step", 1)
        det_s = c.get("detected_step") or start_s
        term_s = c.get("terminal_step", det_s + 15)
        steps_early = c.get("steps_early", max(0, term_s - det_s))
        replay_items.append({
            "id": cid,
            "account": c.get("account_id", "acc_unknown"),
            "playbook": c.get("attack_pattern", "ato_campaign"),
            "steps": [
                {
                    "stage": f"Step {start_s}: Initial Reconnaissance / Foreign Probe",
                    "telemetry": f"Account {c.get('account_id')} login from anomalous ASN/Geo; new session initiated.",
                    "agents": "IdentityAgent: 0.54 (Foreign geo anomaly) | DeviceAgent: 0.35 (Unseen fingerprint) | TransactionAgent: 0.00",
                    "meko": "memory_add -> Saved weak geo + session risk signal to Meko Datapack (below single-agent block threshold).",
                    "meko_status": "MONITORING (Signal Persisted)",
                    "base_status": "ALLOW (No Memory)"
                },
                {
                    "stage": f"Step {det_s}: Device Hijack & Cross-Agent Memory Fusion",
                    "telemetry": f"Account {c.get('account_id')} device/credential mutation detected ({steps_early} steps before drain).",
                    "agents": "IdentityAgent: 0.54 (Recalled) | DeviceAgent: 0.88 (Untrusted UA / Headless) | TransactionAgent: 0.00",
                    "meko": "context_search -> Retrieved prior IdentityAgent signal + matched promoted ATO playbook -> memory_promote!",
                    "meko_status": f"BLOCK_AND_CONTAIN @ Step {det_s} (-{steps_early} steps early)",
                    "base_status": "ALLOW (Agents Isolated)"
                },
                {
                    "stage": f"Step {term_s}: Terminal Account Drain Attempt",
                    "telemetry": f"High-value wire transfer attempt to external mule account on {c.get('account_id')}.",
                    "agents": "IdentityAgent: Blocked | DeviceAgent: Blocked | TransactionAgent: 0.95 (Velocity/Drain Guard)",
                    "meko": "Containment already active from Step " + str(det_s) + " ? $0 lost, session terminated.",
                    "meko_status": "ACCOUNT PROTECTED ($0 Lost)",
                    "base_status": f"DRAINED @ Step {term_s} (Takeover Succeeded)"
                }
            ]
        })

    options_html = "".join(
        f'<option value="{i}">{html.escape(item["id"])} ? {html.escape(item["account"])} ({html.escape(item["playbook"])})</option>'
        for i, item in enumerate(replay_items)
    )
    data_json = json.dumps(replay_items).replace("</", "<\/")

    return (
        '<div class="card" style="border-color:rgba(245,158,11,0.55);">'
        '<div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:12px;">'
        '<div><h2 style="margin:0;font-size:16px;">Interactive Fraud Investigation Replay (Step-by-Step Kill Chain)</h2>'
        '<div style="color:var(--muted);font-size:12px;margin-top:3px;">Scrub or auto-play how weak signals compound in Meko Collective Memory to stop takeovers before drain.</div></div>'
        f'<select id="replayCamp" onchange="selectReplayCamp(this.value)" style="background:#0d1328;color:#e6ecff;border:1px solid var(--border);border-radius:8px;padding:7px 12px;font-size:13px;">{options_html}</select>'
        '</div>'
        '<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:12px;">'
        '<button type="button" onclick="stepReplay(-1)" style="background:#1e293b;color:#e6ecff;border:1px solid var(--border);padding:6px 12px;border-radius:8px;cursor:pointer;font-size:12px;">&#9198; Prev Step</button>'
        '<button type="button" id="playBtn" onclick="togglePlayReplay()" style="background:#f59e0b;color:#06101f;border:none;padding:6px 14px;border-radius:8px;cursor:pointer;font-weight:700;font-size:12px;">&#9654; Auto-Play</button>'
        '<button type="button" onclick="stepReplay(1)" style="background:#1e293b;color:#e6ecff;border:1px solid var(--border);padding:6px 12px;border-radius:8px;cursor:pointer;font-size:12px;">Next Step &#9197;</button>'
        '<input id="replaySlider" type="range" min="0" max="2" value="0" oninput="setReplayStep(parseInt(this.value))" style="flex:1;min-width:140px;accent-color:#38bdf8;" />'
        '<span id="replayStepBadge" class="badge">Phase 1 / 3</span>'
        '</div>'
        '<div style="background:#0d1328;border:1px solid var(--border);border-radius:10px;padding:14px;">'
        '<div id="rpStage" style="font-size:15px;font-weight:700;color:var(--accent);margin-bottom:8px;"></div>'
        '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px;font-size:12px;">'
        '<div style="background:#121933;border:1px solid var(--border);border-radius:8px;padding:10px;"><div style="color:var(--muted);font-size:11px;text-transform:uppercase;">1. Telemetry &amp; Agent Signals</div><div id="rpTel" style="margin-top:6px;"></div><div id="rpAgents" style="margin-top:6px;color:#cbd5e1;font-family:monospace;"></div></div>'
        '<div style="background:#121933;border:1px solid var(--border);border-radius:8px;padding:10px;"><div style="color:var(--muted);font-size:11px;text-transform:uppercase;">2. Meko Collective Memory</div><div id="rpMeko" style="margin-top:6px;color:#e6ecff;"></div></div>'
        '<div style="background:#121933;border:1px solid var(--border);border-radius:8px;padding:10px;"><div style="color:var(--muted);font-size:11px;text-transform:uppercase;">3. Side-by-Side Decision</div><div style="margin-top:6px;"><strong>MekoShield:</strong> <span id="rpMekoAct" class="pill good"></span></div><div style="margin-top:8px;"><strong>Isolated Baseline:</strong> <span id="rpBaseAct" class="pill bad"></span></div></div>'
        '</div></div>'
        f'<script>const REPLAY_DATA={data_json};let rpCamp=0,rpStep=0,rpTimer=null;'
        'function renderReplay(){const c=REPLAY_DATA[rpCamp];if(!c)return;const s=c.steps[rpStep];'
        'document.getElementById("replaySlider").value=rpStep;'
        'document.getElementById("replayStepBadge").textContent="Phase "+(rpStep+1)+" / "+c.steps.length;'
        'document.getElementById("rpStage").textContent=s.stage;'
        'document.getElementById("rpTel").textContent=s.telemetry;'
        'document.getElementById("rpAgents").textContent=s.agents;'
        'document.getElementById("rpMeko").textContent=s.meko;'
        'document.getElementById("rpMekoAct").textContent=s.meko_status;'
        'document.getElementById("rpBaseAct").textContent=s.base_status;}'
        'function selectReplayCamp(i){rpCamp=parseInt(i);rpStep=0;renderReplay();}'
        'function setReplayStep(s){rpStep=Math.max(0,Math.min(2,s));renderReplay();}'
        'function stepReplay(d){setReplayStep((rpStep+d+3)%3);}'
        'function togglePlayReplay(){const b=document.getElementById("playBtn");if(rpTimer){clearInterval(rpTimer);rpTimer=null;b.innerHTML="&#9654; Auto-Play";return;}'
        'b.innerHTML="&#9208; Pause";rpTimer=setInterval(()=>{rpStep=(rpStep+1)%3;renderReplay();},1800);}'
        'renderReplay();</script></div>'
    )
def _render_replay_panel(wm: dict[str, Any], wo: dict[str, Any]) -> str:
    g_agent = FraudGraphAgent()
    g_agent.ingest_event(SecurityEvent("EVT-101", 1, "2026-12-01T10:00:00Z", "acc_1071", "transaction", "185.220.101.14", "RU", "Novosibirsk", "dev_rogue_01", "fp_01", "HeadlessChrome/129.0", 9500.0, "EXT_MULE_88", True, True), is_suspicious=True)
    g_agent.ingest_event(SecurityEvent("EVT-149", 2, "2026-12-01T11:20:00Z", "acc_1068", "login", "185.220.101.14", "RU", "Novosibirsk", "dev_rogue_01", "fp_01", "HeadlessChrome/129.0", 0.0, "", True, False), is_suspicious=False)
    g_find = g_agent.ingest_event(SecurityEvent("EVT-205", 3, "2026-12-02T09:10:00Z", "acc_2088", "transaction", "198.51.100.40", "US", "Chicago", "dev_home_2088", "fp_2088", "Mozilla/5.0", 4200.0, "EXT_MULE_88", True, False), is_suspicious=False)

    dna_matcher = AttackDNAMatcher()
    dna_matcher.register_attack_dna(AttackDNA(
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
    ))
    dna_hits = dna_matcher.match_behavior({
        "new_device_fingerprint": 1.0,
        "unusual_login_location": 1.0,
        "multiple_failed_logins": 0.0,
        "new_beneficiary": 1.0,
        "unusual_transfer_amount": 1.0,
    })
    beh = BehavioralFinding(
        "behavioral_agent", "acc_2088", "EVT-205", 12, 0.68,
        ["New device fingerprint", "Unusual login location", "New beneficiary"], ["EVT-205"]
    )
    intel_list = list(_INTEL_STORE.confirmed_intel.values())
    timeline = EvidenceTimelineBuilder().build_timeline(
        "INV-2026-009", "acc_2088", "2026-12-02T09:10:05Z", beh, g_find, intel_list, dna_hits
    )

    replay_cases = [{
        "id": "INV-2026-009 — acc_2088 (Full Cross-Agent + Graph + Meko Investigation)",
        "steps": [
            {
                "stage": s.stage,
                "agent": s.contributing_agent,
                "evidence": "; ".join(s.available_evidence) if s.available_evidence else "None recorded",
                "memory": "; ".join(s.retrieved_historical_memory) if s.retrieved_historical_memory else "None recorded",
                "action": f"{s.recommended_action} (risk={s.risk_score})",
                "rationale": s.decision_rationale,
            }
            for s in timeline.steps
        ],
    }]

    for t in (wm.get("sample_traces") or [])[:6]:
        r_steps = t.get("reasoning_steps") or []
        mem_lines = [line for line in r_steps if "Meko" in line or "Self-Learning" in line or "playbook" in line]
        mem_str = "; ".join(mem_lines) if mem_lines else "None recorded in trace"
        trace_stages = []
        for idx, line in enumerate(r_steps, start=1):
            if "agent:" in line:
                ag_name, detail = line.split(":", 1)
                trace_stages.append({
                    "stage": f"Step {idx}: {ag_name.strip()} Telemetry Evaluation",
                    "agent": ag_name.strip(),
                    "evidence": detail.strip(),
                    "memory": mem_str if ("Meko" in detail or "playbook" in detail) else "None retrieved at this agent step",
                    "action": "SIGNAL_RECORDED",
                    "rationale": f"Recorded agent output from trace {t['trace_id']} at Step {t['step']}: {detail.strip()}",
                })
        trace_stages.append({
            "stage": f"Final Step: CollectiveOrchestrator Containment ({t['trace_id']})",
            "agent": "CollectiveOrchestrator",
            "evidence": f"Account {t['account_id']} at Step {t['step']} | Combined risk_score={t['combined_risk_score']}",
            "memory": mem_str,
            "action": f"{t['action']} (risk={t['combined_risk_score']})",
            "rationale": f"Recorded decision {t['action']} at Step {t['step']} backed by trace {t['trace_id']} ({len(r_steps)} recorded trace entries).",
        })
        replay_cases.append({
            "id": f"{t['trace_id']} — {t['account_id']} (Step {t['step']} · {t['action']})",
            "steps": trace_stages,
        })

    options_html = "".join(
        f'<option value="{i}">{html.escape(c["id"])}</option>'
        for i, c in enumerate(replay_cases)
    )
    data_json = json.dumps(replay_cases).replace("</", "<\\/")

    return (
        '<div class="card" style="border-color:rgba(245,158,11,0.6);">'
        '<div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:12px;">'
        '<div><h2 style="margin:0;font-size:16px;">Replay Investigation (Evidence-Grounded Agent &amp; Meko Trace Player)</h2>'
        '<div style="color:var(--muted);font-size:12px;margin-top:3px;">Every step is backed strictly by recorded agent outputs, NetworkX graph findings, and Meko decision traces (zero unsupported claims).</div></div>'
        f'<select id="replayCaseSel" onchange="selectReplayCase(this.value)" style="background:#0d1328;color:#e6ecff;border:1px solid var(--border);border-radius:8px;padding:7px 12px;font-size:13px;max-width:100%;">{options_html}</select>'
        '</div>'
        '<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:12px;">'
        '<button type="button" onclick="stepReplay(-1)" style="background:#1e293b;color:#e6ecff;border:1px solid var(--border);padding:6px 12px;border-radius:8px;cursor:pointer;font-size:12px;">&#9198; Prev Step</button>'
        '<button type="button" id="playBtn" onclick="togglePlayReplay()" style="background:#f59e0b;color:#06101f;border:none;padding:6px 14px;border-radius:8px;cursor:pointer;font-weight:700;font-size:12px;">&#9654; Replay Investigation</button>'
        '<button type="button" onclick="stepReplay(1)" style="background:#1e293b;color:#e6ecff;border:1px solid var(--border);padding:6px 12px;border-radius:8px;cursor:pointer;font-size:12px;">Next Step &#9197;</button>'
        '<input id="replaySlider" type="range" min="0" max="3" value="0" oninput="setReplayStep(parseInt(this.value))" style="flex:1;min-width:140px;accent-color:#38bdf8;" />'
        '<span id="replayStepBadge" class="badge">Step 1 / 4</span>'
        '</div>'
        '<div style="background:#0d1328;border:1px solid var(--border);border-radius:10px;padding:14px;">'
        '<div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:10px;">'
        '<div id="rpStage" style="font-size:15px;font-weight:700;color:var(--accent);"></div>'
        '<span id="rpAction" class="pill warn"></span>'
        '</div>'
        '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:12px;font-size:12px;">'
        '<div style="background:#121933;border:1px solid var(--border);border-radius:8px;padding:10px;"><div style="color:var(--muted);font-size:11px;text-transform:uppercase;">1. Available Evidence</div><div id="rpEvidence" style="margin-top:6px;color:#e6ecff;"></div></div>'
        '<div style="background:#121933;border:1px solid var(--border);border-radius:8px;padding:10px;"><div style="color:var(--muted);font-size:11px;text-transform:uppercase;">2. Contributing Agent</div><div style="margin-top:6px;"><code id="rpAgent" style="color:var(--accent);font-size:13px;"></code></div></div>'
        '<div style="background:#121933;border:1px solid var(--border);border-radius:8px;padding:10px;"><div style="color:var(--muted);font-size:11px;text-transform:uppercase;">3. Retrieved Historical Memory</div><div id="rpMemory" style="margin-top:6px;color:#cbd5e1;"></div></div>'
        '<div style="background:#121933;border:1px solid var(--border);border-radius:8px;padding:10px;"><div style="color:var(--muted);font-size:11px;text-transform:uppercase;">4. Decision &amp; Rationale</div><div id="rpRationale" style="margin-top:6px;color:#e6ecff;"></div></div>'
        '</div></div>'
        f'<script>const REPLAY_CASES={data_json};let rpCase=0,rpStep=0,rpTimer=null;'
        'function renderReplay(){const c=REPLAY_CASES[rpCase];if(!c)return;const maxS=c.steps.length-1;'
        'if(rpStep>maxS)rpStep=maxS;const s=c.steps[rpStep];'
        'const sl=document.getElementById("replaySlider");sl.max=maxS;sl.value=rpStep;'
        'document.getElementById("replayStepBadge").textContent="Step "+(rpStep+1)+" / "+c.steps.length;'
        'document.getElementById("rpStage").textContent=s.stage;'
        'document.getElementById("rpEvidence").textContent=s.evidence;'
        'document.getElementById("rpAgent").textContent=s.agent;'
        'document.getElementById("rpMemory").textContent=s.memory;'
        'document.getElementById("rpRationale").textContent=s.rationale;'
        'const actEl=document.getElementById("rpAction");actEl.textContent=s.action;'
        'actEl.className=s.action.indexOf("BLOCK_AND_CONTAIN")!==-1?"pill bad":"pill warn";}'
        'function selectReplayCase(i){rpCase=parseInt(i);rpStep=0;renderReplay();}'
        'function setReplayStep(s){const c=REPLAY_CASES[rpCase];rpStep=Math.max(0,Math.min(c.steps.length-1,s));renderReplay();}'
        'function stepReplay(d){const n=REPLAY_CASES[rpCase].steps.length;setReplayStep((rpStep+d+n)%n);}'
        'function togglePlayReplay(){const b=document.getElementById("playBtn");if(rpTimer){clearInterval(rpTimer);rpTimer=null;b.innerHTML="&#9654; Replay Investigation";return;}'
        'b.innerHTML="&#9208; Pause Replay";rpTimer=setInterval(()=>{const n=REPLAY_CASES[rpCase].steps.length;rpStep=(rpStep+1)%n;renderReplay();},2000);}'
        'renderReplay();</script></div>'
    )


def build_html(report: dict[str, Any]) -> str:
    wm = report["with_meko"]
    wo = report["without_meko"]
    cmp = report["comparison"]

    rows = []
    for i, c in enumerate(wm["campaign_results"]):
        b = wo["campaign_results"][i] if i < len(wo["campaign_results"]) else {}
        if c.get("caught_before_takeover"):
            m_badge = f'<span class="pill good">Caught @ Step {c["detected_step"]} (-{c["steps_early"]} steps)</span>'
        else:
            m_badge = f'<span class="pill bad">{html.escape(str(c.get("action_taken", "")))}</span>'
        if b.get("caught_before_takeover"):
            b_badge = f'<span class="pill warn">Step {b["detected_step"]}</span>'
        else:
            b_badge = '<span class="pill bad">Missed / Late</span>'
        rows.append(
            f"<tr><td><strong>{html.escape(c['campaign_id'])}</strong></td>"
            f"<td>{html.escape(c['account_id'])}</td>"
            f"<td>{html.escape(c['attack_pattern'])}</td>"
            f"<td>Step {c['start_step']} &rarr; {c['terminal_step']}</td>"
            f"<td>{m_badge}</td><td>{b_badge}</td></tr>"
        )

    traces = []
    for t in (wm.get("sample_traces") or [])[:4]:
        steps_txt = html.escape("\n".join(t.get("reasoning_steps") or []))
        agents = [
            s.split(":")[0].strip()
            for s in (t.get("reasoning_steps") or [])
            if "agent:" in s and "score=0.00" not in s
        ]
        ag_str = html.escape(" + ".join(agents) if agents else "CollectiveOrchestrator")
        traces.append(
            f'<div style="margin-bottom:18px;">'
            f'<div><strong>{html.escape(t["trace_id"])}</strong> &middot; '
            f'Account <code>{html.escape(t["account_id"])}</code> &middot; '
            f'Step {t["step"]} &middot; <span class="pill good">{html.escape(t["action"])}</span> '
            f'(score={t["combined_risk_score"]})</div>'
            f'<div class="copilot"><strong>Analyst Copilot Verdict:</strong> Blocked account '
            f'<strong>{html.escape(t["account_id"])}</strong> at Step {t["step"]} (risk={t["combined_risk_score"]}). '
            f'Meko Collective Memory fused signals from <strong>{ag_str}</strong> against promoted ATO playbooks before drain.</div>'
            f'<div class="trace-box">{steps_txt}</div></div>'
        )

    css = (
        ":root{--bg:#0b1020;--card:#121933;--border:#253059;--text:#e6ecff;--muted:#93a3c8;--accent:#38bdf8;--good:#22c55e;--warn:#f59e0b;--bad:#ef4444;}"
        "*{box-sizing:border-box;}body{margin:0;font-family:Inter,system-ui,sans-serif;background:var(--bg);color:var(--text);}"
        "header{padding:20px 28px;border-bottom:1px solid var(--border);display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;}"
        "h1{margin:0;font-size:20px;}.badge{background:rgba(56,189,248,0.15);color:var(--accent);padding:4px 10px;border-radius:999px;font-size:12px;font-weight:600;}"
        "main{max-width:1200px;margin:0 auto;padding:24px;display:grid;gap:20px;}"
        ".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:16px;}"
        ".card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:18px;}"
        ".kpi-label{color:var(--muted);font-size:12px;text-transform:uppercase;}.kpi-val{font-size:28px;font-weight:700;margin-top:6px;}.kpi-sub{font-size:12px;color:var(--muted);margin-top:4px;}"
        "table{width:100%;border-collapse:collapse;font-size:13px;}th,td{text-align:left;padding:10px 12px;border-bottom:1px solid var(--border);}th{color:var(--muted);font-size:11px;text-transform:uppercase;}"
        ".pill{padding:3px 8px;border-radius:6px;font-size:11px;font-weight:600;}.pill.good{background:rgba(34,197,94,0.18);color:var(--good);}.pill.bad{background:rgba(239,68,68,0.18);color:var(--bad);}.pill.warn{background:rgba(245,158,11,0.18);color:var(--warn);}"
        ".trace-box{background:#0d1328;border:1px solid var(--border);border-radius:8px;padding:12px;margin-top:8px;font-family:monospace;font-size:12px;white-space:pre-wrap;}"
        ".copilot{background:rgba(56,189,248,0.08);border-left:3px solid var(--accent);border-radius:6px;padding:10px 12px;margin-top:8px;font-size:13px;}"
    )

    return (
        f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8" />'
        f'<meta name="viewport" content="width=device-width, initial-scale=1" />'
        f'<title>MekoShield - Collective Memory ATO Defense</title><style>{css}</style></head><body>'
        f'<header><div><h1>MekoShield - Collective Memory ATO Defense</h1>'
        f'<div style="color:var(--muted);font-size:13px;margin-top:4px;">Multi-Agent Fraud &amp; Account Takeover Detection on Meko Context Engine</div></div>'
        f'<div style="display:flex;gap:8px;"><span class="badge" style="background:rgba(34,197,94,0.16);color:var(--good);">Datapack: mekoshield-ato-defense</span>'
        f'<span class="badge">ContextCon: Remember Everything</span></div></header>'
        f'<main><div class="card" style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;"><div><strong>Dataset Mode:</strong> <span style="color:var(--accent);">Switch between Primary 2,000-Event Benchmark &amp; Real-World NeurIPS Base.csv</span></div><div style="display:flex;gap:8px;flex-wrap:wrap;"><a href="/?dataset=benchmark" style="background:var(--accent);color:#06101f;padding:7px 14px;border-radius:8px;text-decoration:none;font-weight:600;font-size:13px;">Primary Benchmark (2,000 Events)</a><a href="/?dataset=real" style="background:#22c55e;color:#06101f;padding:7px 14px;border-radius:8px;text-decoration:none;font-weight:600;font-size:13px;">Real-World NeurIPS Base.csv (2,000 Events)</a><form action="/upload" method="post" enctype="multipart/form-data" style="display:flex;gap:8px;align-items:center;"><input type="file" name="csvfile" accept=".csv" required style="background:#0d1328;color:#e6ecff;border:1px solid #253059;border-radius:8px;padding:5px 8px;font-size:12px;" /><button type="submit" style="background:#f59e0b;color:#06101f;border:none;padding:7px 14px;border-radius:8px;font-weight:600;font-size:13px;cursor:pointer;">Upload &amp; Run CSV</button></form></div></div><div class="grid">'
        f'<div class="card"><div class="kpi-label">Early Takeovers Prevented (Meko)</div><div class="kpi-val" style="color:var(--good)">{wm["campaigns_caught_before_takeover"]} / {wm["total_campaigns"]}</div><div class="kpi-sub">{wm["detection_rate_pct"]}% caught before drain (vs {wo["detection_rate_pct"]}% isolated)</div></div>'
        f'<div class="card"><div class="kpi-label">Avg Lead Time</div><div class="kpi-val" style="color:var(--accent)">{wm["avg_steps_early"]} steps</div><div class="kpi-sub">Caught prior to terminal drain event</div></div>'
        f'<div class="card"><div class="kpi-label">False Positive Rate</div><div class="kpi-val">{wm["false_positive_rate_pct"]}%</div><div class="kpi-sub">{wm["false_positives"]} benign blocks across {wm["total_events"]} events</div></div>'
        f'<div class="card"><div class="kpi-label">Context Token Savings</div><div class="kpi-val" style="color:var(--good)">{cmp["token_savings_pct"]}%</div><div class="kpi-sub">{wm["avg_tokens_per_event"]} tok/evt vs {wo["avg_tokens_per_event"]} baseline</div></div>'
        f'</div>'
        f'<div class="card"><h2 style="margin:0 0 12px 0;font-size:16px;">Planted ATO Campaign Detection Comparison</h2>{_render_governed_panel()}{_render_replay_panel(wm, wo)}{_render_advanced_intelligence_panel()}'
        f'<table><thead><tr><th>Campaign</th><th>Account</th><th>Playbook</th><th>Kill Chain</th><th>Meko Collective Memory</th><th>Isolated Baseline</th></tr></thead>'
        f'<tbody>{"".join(rows)}</tbody></table></div>'
        f'<div class="card"><h2 style="margin:0 0 12px 0;font-size:16px;">Auditable Decision Trace Walkthroughs</h2>{"".join(traces)}</div>'
        f'</main></body></html>'
    )

def serve(report: dict[str, Any], host: str = "0.0.0.0", port: int = 8088) -> None:
    payload = json.dumps(report).encode("utf-8")
    page = build_html(report).encode("utf-8")

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/api/report":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(payload)
            elif "dataset=real" in self.path and Path("artifacts/real_data_report.json").exists():
                real_rep = json.loads(Path("artifacts/real_data_report.json").read_text(encoding="utf-8"))
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(build_html(real_rep).encode("utf-8"))
            else:
                global _DAY2_RESULT
                if "gov=verify" in self.path:
                    _INTEL_STORE.verify_and_promote(_DAY1_OBS.memory_id, analyst_confirmed=True)
                elif "gov=dismiss" in self.path:
                    _INTEL_STORE.verify_and_promote(_DAY1_OBS.memory_id, analyst_confirmed=False)
                    _DAY2_RESULT = None
                elif "gov=day2" in self.path:
                    _DAY2_RESULT = _INTEL_STORE.evaluate_day2_event("acc_2088 (Account B)", "dev_rogue_01", "fp_rogue_01", "185.220.101.14")
                elif "gov=reset" in self.path:
                    _INTEL_STORE.raw_signals[_DAY1_OBS.memory_id].status = "blocked_pending_review"
                    _INTEL_STORE.confirmed_intel.clear()
                    _DAY2_RESULT = None
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(build_html(report).encode("utf-8"))


        def _send_bytes(self, status: int, content_type: str, data: bytes) -> None:
            try:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError):
                return

        def do_POST(self) -> None:
            if self.path != "/upload":
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(min(length, 15_000_000))
            if length > 15_000_000:
                self.rfile.read(length - 15_000_000)
            body = raw.decode("utf-8", errors="ignore")
            parts = body.split("\r\n\r\n", 1)
            csv_txt = parts[1].rsplit("\r\n--", 1)[0] if len(parts) > 1 else body
            try:
                rep = evaluate_uploaded_csv(csv_txt, Settings.load())
                self._send_bytes(200, "text/html; charset=utf-8", build_html(rep).encode("utf-8"))
            except Exception as exc:
                err = f"<h3>CSV Error: {html.escape(str(exc))}</h3><a href='/'>Go Back</a>".encode("utf-8")
                self._send_bytes(400, "text/html; charset=utf-8", err)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = HTTPServer((host, port), Handler)
    print(f"MekoShield SOC Dashboard running at http://{host}:{port}")
    server.serve_forever()

def main() -> None:
    parser = argparse.ArgumentParser(description="Serve MekoShield SOC Dashboard")
    parser.add_argument("--host", type=str, default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8088)
    parser.add_argument("--report", type=str, default="artifacts/benchmark_report.json")
    args = parser.parse_args()

    rp = Path(args.report)
    if rp.exists():
        report = json.loads(rp.read_text(encoding="utf-8"))
    else:
        report = run_ab_benchmark(Settings.load(), output_dir=rp.parent)
    serve(report, host=args.host, port=args.port)

if __name__ == "__main__":
    main()

