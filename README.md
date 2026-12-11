# MekoShield — Collective Memory Account Takeover (ATO) Defense

**MekoShield** is a multi-agent Account Takeover (ATO) defense system built on the **Meko Context Engine** for the **Meko ContextCon: Remember Everything** hackathon.

Instead of letting fraud, identity, and device agents operate in isolated silos—or stuffing bloated raw event logs into every LLM prompt—MekoShield connects three specialist agents and an orchestrator through a single governed **Meko Datapack**. Only genuine risk signals are persisted as memories, high-confidence attack patterns are promoted one-way into **Shared Knowledge**, and every intervention is backed by an auditable **Decision Trace**.

---

## Architecture

```mermaid
flowchart TB
    Stream["Synthetic Event Stream (2,000 Events: Logins, Devices, Resets, Transactions)"]
    Stream --> ID["IdentityAgent (Geo & Credential Sentinel)"]
    Stream --> DEV["DeviceAgent (Fingerprint & Session Analyst)"]
    Stream --> TX["TransactionAgent (Velocity & Drain Guard)"]

    subgraph Meko["Meko Context Engine Datapack (MCP / REST + YugabyteDB/SQLite)"]
        MEM["Private & Shared Memories (Risk Signals Only)"]
        KB["Shared Knowledge Base (ATO Playbooks & Promoted Patterns)"]
        CONV["Tiered Conversations (Agent Turn Logs)"]
        TRACE["Decision Traces (Token Cost, Latency, Reasoning)"]
        ART["Artifacts (A/B Benchmark Reports)"]
    end

    ID <-->|"context_search / memory_add"| MEM
    DEV <-->|"context_search / memory_add"| MEM
    TX <-->|"context_search / memory_add"| MEM

    ID --> ORCH["CollectiveOrchestrator (Risk Fusion & Containment)"]
    DEV --> ORCH
    TX --> ORCH

    ORCH -->|"context_search"| KB
    ORCH -->|"memory_promote (Self-Learning Loop)"| KB
    ORCH -->|"trace_record"| TRACE
    ORCH -->|"ALLOW / CHALLENGE / BLOCK_AND_CONTAIN"| Action["Pre-Drain Account Containment"]
```

---

## A/B Benchmark Results (2,000 Events, 18 Planted ATO Campaigns)

Measured deterministically via `python3 scripts/run_benchmark.py --events 2000 --seed 42`:

| Metric | MekoShield (Collective Memory) | Baseline (Isolated Agents) | Delta |
| :--- | :---: | :---: | :---: |
| **Attacks Caught Before Takeover** | **18 / 18 (100.0%)** | 0 / 18 (0.0%) | **+100.0%** |
| **Average Lead Time (Steps Early)** | **18.0 steps** | 0.0 steps | **+18.0 steps** |
| **False Positives** | **0 (0.0%)** | 0 (0.0%) | 0 |
| **Risk Memories Saved / Promoted** | 130 saved / 3 promoted | N/A | Selective signal-only storage |
| **Total Context Tokens** | **1,772,344 (886.17/evt)** | 4,912,098 (2,456.05/evt) | **-63.92% tokens** |

---

## Quickstart

MekoShield runs out-of-the-box on **Python 3.10+** with **zero mandatory external dependencies** (using an embedded SQLite FTS5 + vector Meko-wire store when no local `meko` daemon is running, or connecting automatically to `http://127.0.0.1:7777` when `meko` is active).

### 1. Run the Test Suite

```bash
cd mekoshield
python3 -m unittest discover -s tests -v
```

### 2. Run the 2,000-Event A/B Benchmark

```bash
python3 scripts/run_benchmark.py --events 2000 --seed 42 --out artifacts
```

This generates `artifacts/benchmark_report.json` and `artifacts/mekoshield_context.db` (containing all memories, promoted knowledge, conversations, artifacts, and decision traces).

### 3. Launch the Interactive SOC & Decision Trace Explorer

```bash
python3 scripts/serve_dashboard.py --port 8088 --report artifacts/benchmark_report.json
```

Open `http://127.0.0.1:8088` in your browser to inspect campaign lead-time comparisons and decision traces.

### 4. Connect to a Live Meko Daemon (Optional)

```bash
cp .env.example .env
# Set MEKO_MODE=http and MEKO_API_TOKEN=<your_token>
meko start
python3 scripts/run_benchmark.py --events 2000 --seed 42
```

---

## ContextCon Judging Rubric Mapping

| Criterion (Weight) | How MekoShield Addresses It |
| :--- | :--- |
| **Use of Meko (30%)** | Uses all Meko primitives in one governed datapack: `context_search` (hybrid vector + keyword retrieval), `memory_add` (selective risk-signal persistence), `memory_promote` (one-way self-learning promotion to Shared Knowledge), `conversation_add_message`, `artifact_save`, and full `decision_traces`. |
| **Impact & Usefulness (25%)** | Solves multi-step Account Takeover (ATO) before financial drain occurs—catching **18/18** campaigns an average of **18.0 steps early** with **0 false positives**. |
| **Technical Execution (20%)** | Clean, modular Python package (`src/mekoshield/`), deterministic 2,000-event generator, A/B benchmark runner, interactive SOC dashboard, and automated unit/integration tests. |
| **Innovation (15%)** | Demonstrates cross-agent collective memory fusion where weak, below-threshold signals from Identity, Device, and Transaction agents compound through Meko without polluting memory with normal baseline traffic. |
| **Presentation (10%)** | Includes Mermaid architecture diagram, 3-minute `docs/DEMO_SCRIPT.md`, and 3 real `docs/TRACE_WALKTHROUGHS.md` backed by actual run telemetry. |

---

## Project Structure

```text
mekoshield/
├── README.md
├── LICENSE
├── pyproject.toml
├── requirements.txt
├── .env.example
├── docs/
│   ├── DEMO_SCRIPT.md
│   └── TRACE_WALKTHROUGHS.md
├── scripts/
│   ├── run_benchmark.py
│   └── serve_dashboard.py
├── src/mekoshield/
│   ├── config.py
│   ├── data_generator.py
│   ├── meko_client.py
│   ├── models.py
│   ├── runner.py
│   ├── dashboard.py
│   └── agents/
│       ├── base.py
│       ├── identity_agent.py
│       ├── device_agent.py
│       ├── transaction_agent.py
│       └── orchestrator.py
└── tests/
    ├── test_data_generator.py
    ├── test_meko_client.py
    └── test_pipeline.py
```
