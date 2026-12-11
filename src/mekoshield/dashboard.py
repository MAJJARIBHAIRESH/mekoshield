"""Zero-dependency interactive MekoShield SOC and Decision Trace Explorer."""

from __future__ import annotations

import argparse
import html
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

from mekoshield.config import Settings
from mekoshield.runner import run_ab_benchmark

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
        f'<main><div class="card" style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;"><div><strong>Dataset Mode:</strong> <span style="color:var(--accent);">Switch between Primary 2,000-Event Benchmark &amp; Real-World NeurIPS Base.csv</span></div><div style="display:flex;gap:8px;flex-wrap:wrap;"><a href="/?dataset=benchmark" style="background:var(--accent);color:#06101f;padding:7px 14px;border-radius:8px;text-decoration:none;font-weight:600;font-size:13px;">Primary Benchmark (2,000 Events)</a><a href="/?dataset=real" style="background:#22c55e;color:#06101f;padding:7px 14px;border-radius:8px;text-decoration:none;font-weight:600;font-size:13px;">Real-World NeurIPS Base.csv (2,000 Events)</a></div></div><div class="grid">'
        f'<div class="card"><div class="kpi-label">Early Takeovers Prevented (Meko)</div><div class="kpi-val" style="color:var(--good)">{wm["campaigns_caught_before_takeover"]} / {wm["total_campaigns"]}</div><div class="kpi-sub">{wm["detection_rate_pct"]}% caught before drain (vs {wo["detection_rate_pct"]}% isolated)</div></div>'
        f'<div class="card"><div class="kpi-label">Avg Lead Time</div><div class="kpi-val" style="color:var(--accent)">{wm["avg_steps_early"]} steps</div><div class="kpi-sub">Caught prior to terminal drain event</div></div>'
        f'<div class="card"><div class="kpi-label">False Positive Rate</div><div class="kpi-val">{wm["false_positive_rate_pct"]}%</div><div class="kpi-sub">{wm["false_positives"]} benign blocks across {wm["total_events"]} events</div></div>'
        f'<div class="card"><div class="kpi-label">Context Token Savings</div><div class="kpi-val" style="color:var(--good)">{cmp["token_savings_pct"]}%</div><div class="kpi-sub">{wm["avg_tokens_per_event"]} tok/evt vs {wo["avg_tokens_per_event"]} baseline</div></div>'
        f'</div>'
        f'<div class="card"><h2 style="margin:0 0 12px 0;font-size:16px;">Planted ATO Campaign Detection Comparison</h2>'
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
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(page)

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
