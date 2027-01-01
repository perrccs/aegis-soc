# ALYA reference

[back to the guide](../README.md) · [settings](#settings) · [metrics](#service-metrics) · [capacity](#capacity-planning) · [source map](#source-map) · [delivery lab](#delivery-lab)

looking for that one setting you changed and forgot about? check the config ALYA actually loaded first. editing the sample won't do much if you've got a local override

## settings

these are the [sample defaults](../configs/alya.json). check [which config is active](../README.md#configure-a-real-host) before editing

| setting | sample value | what to verify |
| --- | --- | --- |
| `listen_addr` | `127.0.0.1:8088` | local address for both the console and metrics. |
| `crowdsec_webhook_addr` | `127.0.0.1:9001` | match the notification target to this host and port. |
| `require_existing_state` | `false` | set to true after initial setup to require the queue, audit log and credentials. |
| `queue_path` | `data/events.json` | use a private, writable directory on persistent storage. |
| `scan_interval` | `15m` | interval between local checks. minimum accepted interval is one second. |
| `scan_host_journal` | `true` | check journal access for host and external reports. |
| `file_integrity` | `true` | verify the first baseline and protect the queue’s `.host-state` file. |
| `tcp_pressure` | `true` | verify access to the intended network namespace and procfs. |
| `scan_ssh_journal` | `true` | verify SSH authentication records are visible to the service account. |
| `resource_mode` | `normal` | use `offline` or `critical` to pause model traffic. |
| `ai_activation.minimum_risk_score` | `80` | score threshold for a local flag. |
| `ai_activation.correlation_window` | `10m` | window for comparing distinct scenario names. |
| `ai_activation.duplicate_cooldown` | `1h` | suppress repeated escalations from the same IP. |
| `ai_activation.automatic_min_interval` | `10s` | minimum spacing between automatic reservations. minimum value is one second. |
| `ai_activation.manual_only_scenarios` | `[]` | exact CrowdSec names for local review of noncritical alerts. |
| `ai_activation.daily_request_limit` | `6` | routine chat attempts per UTC day. |
| `ai_activation.daily_token_budget` | `20000` | token estimate for shadow mode only. |
| `token_budget_per_incident` | `5000` | this setting belongs at the top level of the JSON file. |

## service metrics

on a normal install you can get the counters here

```bash
curl -u viewer -fsS http://127.0.0.1:8088/metrics | grep '^alya_'
```

counters appear on first use and reset on restart. compare the same time window. a missing counter in a fresh process can just mean that thing hasn't happened yet

| counter | what it tells you |
| --- | --- |
| `alya_alerts_total` | webhook events saved successfully |
| `alya_escalations_total` | webhook events routed to level 1 |
| `alya_ai_flagged_total` | webhook events flagged by the live-mode arrival policy |
| `alya_ai_cooldown_total` | webhook escalations suppressed by the local cooldown |
| `alya_queue_errors_total` | webhook writes that failed |
| `alya_scans_total` | periodic checks that reached the local findings stage |
| `alya_scan_findings_total` | findings logged for a new or changed source group |
| `alya_journal_findings_total` | SSH findings saved from the journal |
| `alya_journal_incomplete_total` | reads with unreadable entries or at the 5,000-entry limit |
| `alya_host_findings_total` | new host findings stored |
| `alya_host_critical_total` | critical host findings stored |
| `alya_host_coverage_warnings_total` | host scans with gaps or no visible journal entries when enabled |
| `alya_journal_errors_total` | journal collection or storage errors |
| `alya_automatic_deferred_total` | times the worker paused for request spacing. one event may cause multiple pauses. |
| `alya_model_requests_total` | automatic and manual attempts across providers |
| `alya_chat_requests_total` | manual attempts included in the model total |
| `alya_model_errors_total` | failed assessment calls |

compare the request counters with your provider bill for the same week. then read a few reports. check whether they pointed you to anything you would've missed

## capacity planning

get a baseline on a normal day. run the same commands again when alerts are coming in fast

```bash
free -h
vmstat 1 5
ps -C alya -o pid,pcpu,rss,etime
du -h data/events.json
df -h data
```

start with the receiver and local checks. watch available memory, the later swap-in and swap-out samples, process RSS and free disk space. add heavier services one at a time or you'll be guessing which one changed things

### queue growth

check the queue size. ALYA keeps every event in memory and writes a replacement snapshot on each change. even if you ask the CLI for ten rows it still loads the file

- leave space for the current file, a replacement and whatever comes in next
- one writer per file. keep private backups outside Git
- plan downtime before rewriting the snapshot gets painfully slow
- when archiving, keep unresolved events and recent reservations. a fresh file starts over on IDs and spending history
- follow the [queue maintenance guide](../RECOMMENDATIONS.md#protect-the-queue) for backup and restoration steps

nothing expires automatically. if you move storage later, keep the review status, journal cursors, reservations and case references with the events

## source map

pick one alert and follow it through these files

| stop | source | what to look for |
| --- | --- | --- |
| 1 | [entry point](../cmd/integration/main.go) | active config, queue lock and listeners |
| 2 | [webhook](../internal/ingestion/ingestion.go) and [SSH reader](../internal/scheduler/journal.go) | validation and event creation |
| 3 | [policy](../internal/policy/policy.go) | allowlist and escalation rules |
| 4 | [scheduler](../internal/scheduler/scheduler.go) | risk scores and cooldowns |
| 5 | [queue](../internal/queue/queue.go) | snapshot writes and error handling |
| 6 | [periodic scanner](../internal/scheduler/scan.go) | source grouping and local findings |
| 7 | [investigation worker](../internal/scheduler/investigate.go) and [reservations](../internal/queue/investigation.go) | eligibility checks and saved reservations |
| 8 | [model client](../internal/provider/client.go) | outbound fields, request limits and response validation |
| 9 | [review CLI](../cmd/integration/review.go) | event lookup and manual review |

## delivery lab

finish [steps 1–5 of the local lab](../README.md#run-locally) first. keep the same two terminals and temporary directory open

the next test separates a valid webhook token from a successful delivery. we'll use the same temporary queue so you can also see which state survives a restart

the last thing we did was stop ALYA and review ID 2. in terminal A restart it with the same lab config. if you closed that terminal, set `lab` to the original directory first. keep the Vigil variables unset like in step 2

```bash
ALYA_PROVIDER_DIR=off ./scripts/run.sh --config "$lab/config.json"
```

in terminal B we're gonna send the same fake event three ways. keep shell tracing off so it doesn't print the webhook token

before you run it, pick which one you think actually makes it into the queue

1. a good alert with no token
2. the right token and an array with one good alert
3. the right token and the alert by itself

```bash
(
  set -eu
  set +x
  url=http://127.0.0.1:19001/webhooks/crowdsec
  event='{"source_ip":"192.0.2.23","scenario":"lab/delivery","severity":"medium"}'
  curl -sS -o /dev/null -w 'no token    %{http_code}\n' \
    -H 'Content-Type: application/json' -d "$event" "$url"
  for body in "[$event]" "$event"; do
    printf 'Authorization: Bearer %s\n' "$(<"$lab/events.json.access/webhook")" |
      curl -sS -o /dev/null -w 'with token  %{http_code}\n' \
        -H @- -H 'Content-Type: application/json' -d "$body" "$url"
  done
)
./scripts/run.sh --config "$lab/config.json" show 4
```

**expected results**

| result | how far it got |
| --- | --- |
| `401` | stopped at authentication. the receiver never needed to look at the scenario |
| `400` | the token worked. the JSON was valid too. the receiver expected an object and got a list |
| `202` | accepted and saved. now you have something to look up |

if you ran the four-alert demo once, the new event is **ID 4**. the two rejected requests didn't take an ID. look for `lab/delivery`, risk `40` and `below_threshold` to confirm delivery

the [audit log](../SECURITY.md#isolation-and-audit) records authentication before the body gets checked. two requests passed authentication. only one of those had a body the receiver could save

one more check. run `./scripts/run.sh --config "$lab/config.json" show 2` again. the old review should still be there even though the counters started over

stop terminal A with ctrl+C when you're done. the temporary directory still has the test credentials. keep it private and clean up that specific lab directory when you're finished with the records
