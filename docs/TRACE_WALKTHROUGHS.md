# MekoShield — Decision Trace Walkthroughs

These three walkthroughs are captured directly from `artifacts/benchmark_report.json` (`--events 2000 --seed 42`).

---

## 1. Trace `tr_333b0fe0d4f7` — Early Probe Containment (`acc_1071`, Step 45)

- **Event:** `evt_00045` (`login`, `RU/Novosibirsk`, `dev_rogue_01`, `HeadlessChrome/129.0.6668.70`)
- **Action:** `BLOCK_AND_CONTAIN` (Combined Score: `0.99`)
- **Tokens / Latency:** `706` tokens | `20.189 ms`
- **Retrieved Context IDs:** `mem_946ad1a92558`, `mem_ea4b91bd1212`, `kb_7ae0c6425333`
- **Promoted Knowledge IDs:** `kb_e735f8cff677`, `kb_97253c47b29a`
- **Step-by-Step Reasoning:**
  1. `identity_agent` scored `0.54` for foreign login (`RU/Novosibirsk` vs home `US`) matched against the seeded ATO playbook (`kb_7ae0c6425333`) and wrote `mem_946ad1a92558`.
  2. `device_agent` retrieved `identity_agent`'s memory via `context_search`, elevating an untrusted headless browser signal from `0.58` to `0.88`.
  3. `CollectiveOrchestrator` fused both signals and contained `acc_1071` at Step 45—preventing the subsequent `device_change`, `mfa_reset`, and drain transaction.
  4. **Self-Learning Loop:** Both confirmed risk signals were promoted via `memory_promote` into Shared Knowledge for future accounts.

---

## 2. Trace `tr_2df546a2e143` — SIM-Swap Device Drift (`acc_1068`, Step 149)

- **Event:** `evt_00149` (`device_change`, home geo `US`, `dev_rogue_02`, `python-requests/2.32.3`)
- **Action:** `BLOCK_AND_CONTAIN` (Combined Score: `0.87`)
- **Tokens / Latency:** `938` tokens | `13.556 ms`
- **Retrieved Context IDs:** `mem_fe72085edc58` + 4 Shared Knowledge items (`kb_97253c47b29a`, `kb_c11d4d12e79d`, `kb_7ae0c6425333`, `kb_e735f8cff677`)
- **Step-by-Step Reasoning:**
  1. Because the attacker initiated the SIM-swap `device_change` from a domestic IP, `identity_agent` scored `0.00` (nominal geo).
  2. `device_agent` flagged the untrusted device and automated `python-requests` user-agent (`0.62`), persisting `mem_fe72085edc58`.
  3. `CollectiveOrchestrator` retrieved the prior promoted ATO patterns and `device_agent` memory, elevating combined risk to `0.87` and containing the account before `password_reset`, `mfa_reset`, and drain.

---

## 3. Trace `tr_74cf63993e8a` — Session Hijack Lateral Movement (`acc_1033`, Step 253)

- **Event:** `evt_00253` (`login`, `NG/Lagos`, `dev_home_033`, spoofed fingerprint)
- **Action:** `BLOCK_AND_CONTAIN` (Combined Score: `0.99`)
- **Tokens / Latency:** `902` tokens | `19.997 ms`
- **Retrieved Context IDs:** `mem_b79f23024041`, `mem_160c42f4f6e2` + 4 Shared Knowledge items
- **Step-by-Step Reasoning:**
  1. `identity_agent` scored `0.60` (foreign login from `NG/Lagos` vs home `CA`, boosted by 4 promoted ATO playbook patterns in Shared Knowledge).
  2. `device_agent` detected fingerprint drift on `dev_home_033` and retrieved `identity_agent`'s memory, raising its score to `0.74`.
  3. `CollectiveOrchestrator` fused the cross-agent context to trigger `BLOCK_AND_CONTAIN` (`0.99`) at the initial probe step.
