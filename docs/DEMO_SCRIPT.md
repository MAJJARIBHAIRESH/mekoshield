# MekoShield — 3-Minute ContextCon Demo Script

**Target Runtime:** 3:00  
**Format:** Screen recording (Terminal + Browser SOC Dashboard)

---

## 0:00 – 0:35 | The Problem: Context Silos in Account Takeover (ATO)
- **Visual:** Show the architecture diagram in `README.md`.
- **Narration:**
  > "Account takeovers rarely happen in a single click. Attackers probe an account from a foreign IP, bind a headless device, reset MFA, and drain funds several steps later. Traditional fraud systems fail for two reasons: either specialist agents work in silos and miss the multi-step chain, or teams stuff entire raw event logs into prompts—burning tokens and latency. MekoShield solves both using **Meko Context Engine**."

---

## 0:35 – 1:15 | Live Execution: 2,000-Event A/B Benchmark
- **Visual:** Run tests and benchmark in terminal:
  ```bash
  python3 -m unittest discover -s tests -v
  python3 scripts/run_benchmark.py --events 2000 --seed 42 --out artifacts
  ```
- **Narration:**
  > "We generate a deterministic stream of 2,000 security events across 80 accounts with 18 planted multi-step ATO campaigns—credential stuffing, SIM-swap MFA bypass, session hijacking, and low-and-slow recon. We run the exact same three agents twice: once isolated without shared memory, and once connected to a shared Meko datapack."
- **Highlight on Screen:**
  - **Without Meko:** `0/18` caught before takeover, `2,456` tokens/event.
  - **With Meko Collective Memory:** `18/18 (100%)` caught before takeover, **18.0 steps early** on average, **0 false positives**, and **63.92% fewer context tokens**.

---

## 1:15 – 2:15 | SOC Dashboard & Decision Trace Walkthrough
- **Visual:** Launch dashboard and open `http://127.0.0.1:8088`:
  ```bash
  python3 scripts/serve_dashboard.py --port 8088
  ```
- **Narration:**
  > "In the MekoShield SOC Explorer, every campaign shows when MekoShield contained the account versus the isolated baseline. Look at Trace `tr_333b0fe0d4f7` for account `acc_1071` at Step 45: IdentityAgent flagged a foreign login from Novosibirsk (`0.54`), and DeviceAgent immediately retrieved that memory via Meko `context_search` to elevate the headless browser probe to `0.88`. The orchestrator fused both signals to trigger `BLOCK_AND_CONTAIN` **before** the attacker ever reached the device-change, MFA-reset, or drain steps."

---

## 2:15 – 3:00 | Self-Learning Loop & Closing
- **Visual:** Point to the `promoted_memory_ids` in the trace box (`Self-Learning Loop promoted 2 memory item(s) to Shared Knowledge`).
- **Narration:**
  > "Crucially, MekoShield doesn't pollute memory with normal traffic—only 130 risk signals were saved across 2,000 events. Once a multi-agent takeover is confirmed, `memory_promote` promotes the pattern into Shared Knowledge so every future session benefits automatically. Collective memory, 63.9% token savings, and full decision traceability—all powered by Meko."
