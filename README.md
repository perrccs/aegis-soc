# AEGIS SOC

Event-driven, autonomous Security Operations Center — the defensive counterpart to ARTEX.

Built for low-end infrastructure (Pentium G3260, 15GiB RAM) with minimal LLM costs. The AI only investigates when an event actually requires it.

## What this is

The planned architecture uses these components. The current binary implements ingestion, policy routing, queue storage and metrics.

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

Caching, incident budgets and AI investigation are design goals. The scheduler currently logs scheduling and deferral decisions. It makes no model calls.

## Quick start

```bash
# Build
git clone https://github.com/perrccs/aegis-soc.git
cd aegis-soc
# Requires Go 1.26+
./scripts/build.sh

# Optional local overrides
cp configs/aegis.json configs/aegis.local.json
./scripts/run.sh
```

The runner prefers the ignored local JSON file and accepts an explicit `--config /path/to/config.json`. Relative paths resolve from the repository root when using the runner. Set `NIM_API_KEY`, `NIM_MODEL` and `NIM_BASE_URL` in the environment to override JSON values. No credentials are needed for ingestion.

Both listeners default to loopback. The webhook is unauthenticated. Keep it local or place it behind an authenticated proxy. Configure the CrowdSec notification template to send one JSON object per POST (64 KiB maximum).

```bash
curl -i http://127.0.0.1:9001/webhooks/crowdsec -H 'Content-Type: application/json' \
  -d '{"scenario":"example","source_ip":"192.0.2.1","severity":"high","message":"test"}'
curl http://127.0.0.1:8080/metrics
```

A 202 response means the alert was saved. Scenario, source IP and severity are required. Allowlisted sources and `info` or `low` alerts are recorded at level 0. Other `medium`, `high` and `critical` alerts remain pending at level 1. Existing records are unchanged. Counters appear on first use.

The JSON queue rewrites its entire snapshot on each change. Use one process per file and monitor disk usage. There is no automatic retention limit.

Run `go test -race ./...` and `go vet ./...` from the repository root.

## Resource targets

| Component | RAM target |
|-----------|------------|
| CrowdSec | 100–300 MiB |
| AEGIS integration engine | 30–100 MiB |
| Firewall bouncer | 20–80 MiB |
| Vigil SOC Lite | 1–3 GiB |
| **Combined** | **~1.2–3.5 GiB** |

## Safety goals

- The LLM never gets unrestricted shell access
- Allowlisted IPs are never blocked
- Temporary bans auto-expire
- High-impact actions (server isolation) require human approval
- CrowdSec operates independently of the AI layer

## Hardware this was built on

See `SPECS.md`.

## Status

Early development. Firewall actions are stubs. CrowdSec and its bouncer must enforce decisions independently. Vigil SOC Lite and NIM workers are not connected.
