from pathlib import Path

p = Path("src/mekoshield/dashboard.py")
text = p.read_text(encoding="utf-8")

adv_code = '''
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
'''

if "def _render_advanced_intelligence_panel" not in text:
    text = text.replace("def build_html(", adv_code + "\ndef build_html(", 1)

if "{_render_advanced_intelligence_panel()}" not in text:
    text = text.replace("{_render_governed_panel()}", "{_render_governed_panel()}{_render_advanced_intelligence_panel()}", 1)

p.write_text(text, encoding="utf-8")
print("Added FraudGraphAgent, Attack DNA, and Evidence Timeline panels to dashboard.py!")
