# AEGIS SOC — Design Explanation

For the next AI agent who picks this up.

## Core philosophy

Don't build a heavyweight SIEM. Build an **event-driven, autonomous SOC** that only uses AI when an event actually requires investigation. The LLM is expensive and slow — keep it out of the hot path.

## The three investigation levels

| Level | Trigger | LLM requests | Action |
|-------|---------|--------------|--------|
| 0 | Known malicious (CrowdSec scenario match) | 0 | CrowdSec bouncer blocks immediately |
| 1 | Ambiguous alert needing triage | 1 (target) | AI classifies, recommends contain/ignore |
| 2 | Complex multi-server correlation | 2–5 | Deep investigation, cross-host correlation |

Only unusually complex incidents should activate full agentic investigation.

## Resource-aware operation

The system dynamically reduces background work when the host is overloaded:

- **normal**: full investigation capabilities
- **economy**: reduced investigation frequency
- **critical**: suspend nonessential AI workers
- **offline**: CrowdSec-only protection (deterministic, zero LLM)

## Key design decisions

1. **Don't merge Vigil + CrowdSec into one repo.** Keep them separate, add your own orchestration layer. Preserves their updates.

2. **cscli creates decisions; the bouncer enforces them.** Don't confuse the two.

3. **No unrestricted shell access for the LLM.** Use a restricted response controller instead.

4. **JSON file queue** (not Redis Streams) for simplicity on low-end hardware. Easy to replace later.

5. **Go** for the integration engine — small runtime footprint, easy to cross-compile.

## What's implemented (this repo)

- CrowdSec webhook receiver (`POST /webhooks/crowdsec`)
- Normalized event ingestion with severity/source typing
- Persistent JSON event queue
- Deterministic policy engine (allowlist, max ban duration, severity-based escalation)
- 3-level investigation scheduling
- Resource-aware modes via config
- NVIDIA NIM client with single-attempt requests and a circuit breaker
- Restricted firewall response controller (never blocks allowlisted IPs)
- Agent stubs: triage, investigator, correlator, intel, responder, auditor, reporter
- Prometheus-compatible metrics endpoint on `:8080`
- Docker Compose deployment

## What's next

1. Deploy CrowdSec independently on the host
2. Connect Vigil SOC Lite (lightweight profile — not all 36 services)
3. Compare reserved budgets with provider usage data
4. Replace JSON queue with Redis Streams if needed
5. Build custom dashboard (not just Grafana)
6. Add multi-host support
7. Add Discord/Telegram notifications

## Hardware constraints

This was developed on a Pentium G3260 (2C/2T) with 15GiB RAM. 8.6GiB is typically already used. Every MiB counts. See `SPECS.md` for full details.
