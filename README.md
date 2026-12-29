# AEGIS SOC

AEGIS is a small Go service for collecting and prioritizing CrowdSec alerts and SSH authentication events on a single host. It validates each alert, checks the source IP and severity, and saves the result to a local JSON queue. You can try it with just Go and curl.

[Setup and optimization](RECOMMENDATIONS.md) · [Configuration](configs/aegis.json) · [Design goals](EXPLANATION.md) · [Reference hardware](SPECS.md)

## What happens to an alert?

| First matching rule | Level | Saved status |
| --- | --- | --- |
| Source IP is on the allowlist | 0 | `recorded` |
| Severity is `info` or `low` | 0 | `recorded` |
| Severity is `medium`, `high` or `critical` | 1 | `pending` |

**A pending alert needs review.** The scheduler records its local risk assessment in the queue. Optional NVIDIA NIM assessments stay attached to pending events for human review. Vigil is not connected. CrowdSec and its bouncer handle enforcement independently. Level 2 correlation, automatic responses and live model usage accounting are planned.

## Local detection and periodic checks

AEGIS scores CrowdSec alerts on arrival. At startup and every 15 minutes it checks recent pending alerts and reads SSH authentication messages from the local systemd journal. Five failed attempts from one IP produce a medium finding. A successful login after five failures produces a critical finding. Shared IPs and legitimate retries can cause false positives.

**Without a key, all checks stay local.** With `NIM_API_KEY` set, the scan worker can send a summary of a flagged pending event scoring at least 80 to NVIDIA. The default daily budget allows four attempts. Reports are advisory. AEGIS never runs model output.

| Evidence from the same source IP | Default score |
| --- | --- |
| Single medium / high / critical alert | 40 / 60 / 90 |
| Distinct pending-level scenarios within 10 minutes, at least one high or critical | 80, or 100 if the incoming alert is critical |

A score of 80 or more qualifies. Repeating the same scenario alone adds no points. A flagged alert starts a one-hour cooldown for that IP. A critical alert can override a previous noncritical activation. These are heuristics based on sender labels. They cannot confirm compromise.

Run `./scripts/run.sh pending` to see immediate scores and decisions. The periodic check logs the latest event ID per source for any critical alert, two different scenarios including a high alert, or at least three events across multiple scenarios. Inspect the flagged event and any saved report with `./scripts/run.sh show ID`.

See [tuning and verification](RECOMMENDATIONS.md#tune-local-checks) for the SSH permissions, NVIDIA setup, limits and optional shadow simulation.

## Run locally

Use Bash, Git and Go 1.26 or later. The commands below check out the branch containing this guide. No API key, database or container runtime is required.

```bash
git clone --branch improve-ingestion https://github.com/perrccs/aegis-soc.git
cd aegis-soc
./scripts/build.sh
# Keep the first test local. Leave nim_api_key empty in JSON.
unset NIM_API_KEY
./scripts/run.sh
```

Leave the service running. In another terminal, send one synthetic alert.

```bash
curl -i http://127.0.0.1:9001/webhooks/crowdsec \
  -H 'Content-Type: application/json' \
  -d '{"scenario":"example","source_ip":"192.0.2.1","severity":"high","message":"First test"}'
curl -fsS http://127.0.0.1:8080/metrics
```

Expect **202 Accepted**. On a fresh process, the metrics output should include these two samples in either order.

```text
aegis_alerts_total 1
aegis_escalations_total 1
```

Check `data/events.json` in the repository for a level 1 event with status `pending`. Repeat with `"severity":"low"` and only the alert count should increase. Press Ctrl+C in the first terminal to stop. Events persist across restarts. Counters reset.

## Review alerts locally

Run these commands from the repository root. The first two work while the service is running. Replace `0` with an ID from your list.

```bash
./scripts/run.sh pending 10
./scripts/run.sh show 0
```

`pending` lists the oldest alerts first and omits message bodies. The default is 20 rows, with a maximum of 1,000. `show` prints the full event as JSON, including potentially sensitive log data.

After investigating, stop the service during a maintenance window, mark the event reviewed and restart.

```bash
./scripts/run.sh review 0
./scripts/run.sh
```

Only pending events can be marked reviewed. This preserves the event and updates its status and timestamp without taking any firewall action. If you use a custom config, pass it before each command, for example `./scripts/run.sh --config /path/to/config.json pending`. IDs are local to each queue file.

## Connect CrowdSec

Configure the HTTP notification template to POST one JSON object per request to the webhook above. Map the source IP to a plain address string and supply a severity from the table. The receiver accepts up to 64 KiB and expects a nonempty `scenario`, a valid `source_ip` and a `severity`. The `message` field is optional. Batched arrays and nested source objects require conversion before delivery.

Keep both endpoints on loopback. Neither authenticates callers. The [setup guide](RECOMMENDATIONS.md) covers local overrides, queue maintenance and troubleshooting.

## Develop

```bash
go test -race ./...
go vet ./...
```

Follow an alert through [ingestion](internal/ingestion/ingestion.go), [policy](internal/policy/policy.go), [storage](internal/queue/queue.go) and [scheduling](internal/scheduler/scheduler.go). The [entry point](cmd/integration/main.go) connects the services.
