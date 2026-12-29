# AEGIS SOC

Event-driven, autonomous Security Operations Center — the defensive counterpart to ARTEX.

Built for low-end infrastructure (Pentium G3260, 15GiB RAM) with minimal LLM costs. The AI only investigates when an event actually requires it.

## What this is

A modular SOC platform that integrates:

| Component | Role |
|-----------|------|
| CrowdSec | Log-based detection (deterministic, zero LLM tokens) |
| Suricata | Network IDS |
| Wazuh | Host monitoring |
| Vigil SOC Lite | AI investigation & incident management |
| NVIDIA NIM | Remote LLM inference (no local GPU needed) |
| AEGIS integration engine | Event ingestion, scheduling, policy enforcement (this repo) |

## Architecture

```
CrowdSec webhook ────▶ AEGIS ingestion ────▶ JSON event queue
                                               │
                                               ▼
                                        Policy Engine
                                          (allowlist, severity)
                                               │
              ┌────────────────────────────────┼────────────────────────────────┐
              ▼                                ▼                                ▼
         Level 0                          Level 1                          Level 2
    (CrowdSec only)                  (1 NIM request)              (2–5 NIM requests)
   deterministic block           AI triage + investigate     deep correlation + respond
```

Only ambiguous or complex alerts reach the LLM. Repeat alerts are cached. Token budgets are enforced per incident.

## Quick start

```bash
# Build
git clone https://github.com/perrccs/aegis-soc.git
cd aegis-soc
chmod +x scripts/build.sh scripts/run.sh
./scripts/build.sh

# Configure
cp configs/aegis.json configs/aegis.local.json
# Edit aegis.local.json with your NIM_API_KEY

# Run
NIM_API_KEY=your-key-here ./scripts/run.sh
```

CrowdSec sends alerts to `POST /webhooks/crowdsec`. Metrics available at `:8080/metrics`.

## Resource targets

| Component | RAM target |
|-----------|------------|
| CrowdSec | 100–300 MiB |
| AEGIS integration engine | 30–100 MiB |
| Firewall bouncer | 20–80 MiB |
| Vigil SOC Lite | 1–3 GiB |
| **Combined** | **~1.2–3.5 GiB** |

## Safety

- The LLM never gets unrestricted shell access
- Allowlisted IPs are never blocked
- Temporary bans auto-expire
- High-impact actions (server isolation) require human approval
- CrowdSec operates independently of the AI layer

## Hardware this was built on

See `SPECS.md`.

## Status

Early development. CrowdSec webhook ingestion + JSON queue + policy engine verified working. Vigil SOC Lite integration and NIM scheduling in progress.
