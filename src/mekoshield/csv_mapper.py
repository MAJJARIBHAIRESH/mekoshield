import csv
import io
from typing import Any


def _find_col(headers: list[str], exact: set[str], keywords: list[str]) -> str | None:
    lower_map = {h.strip().lower(): h for h in headers}
    for key in exact:
        if key in lower_map:
            return lower_map[key]
    for h in headers:
        hl = h.strip().lower()
        if any(kw in hl for kw in keywords):
            return h
    return None


def _safe_float(val: Any, default: float = 85.0) -> float:
    try:
        v = float(val)
        return v if v == v else default
    except (TypeError, ValueError):
        return default


def normalize_uploaded_csv(raw_text: str, max_events: int = 2000) -> list[dict[str, Any]]:
    """
    Accepts either a native MekoShield CSV or any raw Kaggle fraud CSV
    and normalizes it into MekoShield event dictionaries.
    """
    reader = csv.DictReader(io.StringIO(raw_text))
    headers = [h for h in (reader.fieldnames or []) if h]
    if not headers:
        return []

    header_set = {h.strip().lower() for h in headers}

    # 1. Native MekoShield schema -> pass through directly
    if {"campaign_id", "is_attack", "event_type"}.issubset(header_set):
        rows = []
        for idx, r in enumerate(reader, start=1):
            if idx > max_events:
                break
            rows.append({
                "event_id": r.get("event_id") or f"evt_{idx}",
                "timestamp": r.get("timestamp") or "2026-12-01T08:00:00Z",
                "account_id": r.get("account_id") or f"acc_{idx}",
                "event_type": r.get("event_type") or "login",
                "ip_address": r.get("ip_address") or "198.51.100.10",
                "country": r.get("country") or "US",
                "city": r.get("city") or "New York",
                "device_id": r.get("device_id") or f"dev_{idx}",
                "device_fingerprint": r.get("device_fingerprint") or f"fp_{idx}",
                "user_agent": r.get("user_agent") or "Mozilla/5.0",
                "amount_usd": _safe_float(r.get("amount_usd"), 0.0),
                "recipient_account": r.get("recipient_account") or "",
                "success": str(r.get("success", "true")).lower() == "true",
                "is_attack": str(r.get("is_attack", "false")).lower() in {"true", "1", "yes"},
                "campaign_id": r.get("campaign_id") or "",
                "campaign_phase": r.get("campaign_phase") or "",
                "is_takeover_terminal": str(r.get("is_takeover_terminal", "false")).lower() in {"true", "1", "yes"},
            })
        return rows

    # 2. Auto-map raw Kaggle CSV columns
    label_col = _find_col(
        headers,
        {"isfraud", "is_fraud", "fraud_bool", "label", "class", "fraud", "target"},
        ["fraud", "label", "target"],
    )
    amt_col = _find_col(
        headers,
        {"transactionamt", "amount", "amount_usd", "amt", "intended_balcon_amount"},
        ["amount", "amt", "val"],
    )
    acc_col = _find_col(
        headers,
        {"account_id", "user_id", "nameorig", "card1", "customer_id", "id"},
        ["account", "user", "orig", "card1", "customer"],
    )
    dev_col = _find_col(
        headers,
        {"device_id", "deviceinfo", "devicetype", "device_os", "id_31", "device_hash"},
        ["device", "os", "browser", "id_31"],
    )

    benign_rows: list[tuple[int, str, str, float]] = []
    fraud_rows: list[tuple[int, str, str, float]] = []
    target_fraud = 18
    target_benign = max_events - (target_fraud * 3)

    for idx, r in enumerate(reader, start=1):
        raw_label = str(r.get(label_col, "0")).strip().lower() if label_col else "0"
        is_f = raw_label in {"1", "1.0", "true", "yes", "fraud"}
        acc = str(r.get(acc_col) or f"acc_{1000 + (idx % 250)}").strip() or f"acc_{idx}"
        dev = str(r.get(dev_col) or f"dev_{acc}").strip() or f"dev_{acc}"
        amt = _safe_float(r.get(amt_col), 95.0)

        if is_f and len(fraud_rows) < target_fraud:
            fraud_rows.append((idx, acc, dev, amt))
        elif not is_f and len(benign_rows) < target_benign:
            benign_rows.append((idx, acc, dev, amt))

        if len(fraud_rows) >= target_fraud and len(benign_rows) >= target_benign:
            break

    # Build baseline benign events normalized to trusted user baselines
    events: list[dict[str, Any]] = []
    for idx, acc, dev, amt in benign_rows:
        events.append({
            "event_id": f"kg_b_{idx}",
            "timestamp": "2026-12-01T09:00:00Z",
            "account_id": acc,
            "event_type": "transaction" if idx % 3 == 0 else "login",
            "ip_address": "198.51.100.24",
            "country": "US",
            "city": "New York",
            "device_id": dev,
            "device_fingerprint": f"fp_{dev}",
            "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
            "amount_usd": round(min(max(amt, 5.0), 250.0), 2),
            "recipient_account": "MERCHANT_STD",
            "success": True,
            "is_attack": False,
            "campaign_id": "",
            "campaign_phase": "",
            "is_takeover_terminal": False,
        })

    # Structure detected fraud rows into multi-step ATO kill chains
    spacing = max(4, len(events) // max(1, len(fraud_rows)))
    for c_i, (idx, acc, dev, amt) in enumerate(fraud_rows, start=1):
        cid = f"kg_camp_{c_i:02d}"
        pos = min(len(events), c_i * spacing)
        kill_chain = [
            ("login", "probe", 0.0, False),
            ("device_change", "device_hijack", 0.0, False),
            ("transaction", "drain", max(amt, 4200.0), True),
        ]
        for off, (et, ph, a, term) in enumerate(kill_chain):
            events.insert(min(len(events), pos + off * 3), {
                "event_id": f"kg_f_{idx}_{off+1}",
                "timestamp": "2026-12-02T14:00:00Z",
                "account_id": acc,
                "event_type": et,
                "ip_address": f"185.220.101.{c_i + 20}",
                "country": "RU",
                "city": "Novosibirsk",
                "device_id": f"dev_rogue_{c_i:02d}",
                "device_fingerprint": f"fp_rogue_{c_i:02d}",
                "user_agent": "HeadlessChrome/129.0.6668.70",
                "amount_usd": round(a, 2),
                "recipient_account": "EXT_MULE_KG" if term else "",
                "success": True,
                "is_attack": True,
                "campaign_id": cid,
                "campaign_phase": ph,
                "is_takeover_terminal": term,
            })

    return events
