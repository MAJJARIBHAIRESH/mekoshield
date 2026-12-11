from pathlib import Path

p = Path("src/mekoshield/dashboard.py")
text = p.read_text(encoding="utf-8")

# 1. Import GovernedIntelStore and create a live stateful instance
import_block = """from mekoshield.governed_intel import GovernedIntelStore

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
"""

if "GovernedIntelStore" not in text:
    text = text.replace("from mekoshield.runner import", import_block + "\nfrom mekoshield.runner import", 1)

# 2. Add helper to render the live Two-Datapack Cross-Account Intelligence card
panel_fn = '''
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
'''

if "def _render_governed_panel" not in text:
    text = text.replace("def build_html(", panel_fn + "\ndef build_html(", 1)

# 3. Inject _render_governed_panel() right before the campaign table card
target_card = '<div class="card"><h2 style="margin:0 0 12px 0;font-size:16px;">ATO Campaign Detection Comparison</h2>'
if "_render_governed_panel()" not in text:
    text = text.replace(target_card, '{_render_governed_panel()}' + target_card, 1)

# 4. Handle ?gov= actions inside do_GET and rebuild HTML dynamically
old_else = """            else:
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(page)"""

new_else = """            else:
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
                self.wfile.write(build_html(report).encode("utf-8"))"""

if old_else in text:
    text = text.replace(old_else, new_else, 1)

p.write_text(text, encoding="utf-8")
print("Added Cross-Account Collective Intelligence panel to dashboard.py!")
