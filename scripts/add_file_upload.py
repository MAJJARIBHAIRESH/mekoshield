from pathlib import Path

p = Path("src/mekoshield/dashboard.py")
text = p.read_text(encoding="utf-8")

# 1. Add helper to parse uploaded CSV and run A/B evaluation
helper_code = '''
import csv
import io
from mekoshield.data_generator import AccountProfile, PlantedCampaignSpec
from mekoshield.models import SecurityEvent
from mekoshield.runner import _evaluate_run

def evaluate_uploaded_csv(csv_text: str, settings: Settings) -> dict[str, Any]:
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
'''

if "def evaluate_uploaded_csv" not in text:
    text = text.replace("def build_html(", helper_code + "\ndef build_html(", 1)

# 2. Add the <form action="/upload"> file input inside the top Dataset Mode card
old_btn = '<a href="/?dataset=real" style="background:#22c55e;color:#06101f;padding:7px 14px;border-radius:8px;text-decoration:none;font-weight:600;font-size:13px;">Real-World NeurIPS Base.csv (2,000 Events)</a>'
new_btn = (
    old_btn +
    '<form action="/upload" method="post" enctype="multipart/form-data" style="display:flex;gap:8px;align-items:center;">'
    '<input type="file" name="csvfile" accept=".csv" required style="background:#0d1328;color:#e6ecff;border:1px solid #253059;border-radius:8px;padding:5px 8px;font-size:12px;" />'
    '<button type="submit" style="background:#f59e0b;color:#06101f;border:none;padding:7px 14px;border-radius:8px;font-weight:600;font-size:13px;cursor:pointer;">Upload &amp; Run CSV</button>'
    '</form>'
)
if 'action="/upload"' not in text:
    text = text.replace(old_btn, new_btn, 1)

# 3. Add do_POST handler inside Handler class
post_handler = '''
        def do_POST(self) -> None:
            if self.path == "/upload":
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length).decode("utf-8", errors="ignore")
                parts = body.split("\\r\\n\\r\\n", 1)
                csv_txt = parts[1].rsplit("\\r\\n--", 1)[0] if len(parts) > 1 else body
                try:
                    rep = evaluate_uploaded_csv(csv_txt, Settings.load())
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.end_headers()
                    self.wfile.write(build_html(rep).encode("utf-8"))
                except Exception as exc:
                    self.send_response(400)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.end_headers()
                    self.wfile.write(f"<h3>CSV Error: {html.escape(str(exc))}</h3><a href='/'>Go Back</a>".encode("utf-8"))
'''

if "def do_POST" not in text:
    text = text.replace("        def log_message(", post_handler + "\n        def log_message(", 1)

p.write_text(text, encoding="utf-8")
print("Added live CSV file upload to dashboard.py!")
