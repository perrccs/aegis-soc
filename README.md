# AEGIS SOC

> [!IMPORTANT]
> **Choose your version.** The default branch (`main`) contains the early CrowdSec receiver, policy engine and JSON queue. This guide covers [`improve-ingestion`](https://github.com/perrccs/aegis-soc/tree/improve-ingestion), which adds SSH monitoring, the review CLI and optional NVIDIA assessments. The [lab commands](#run-locally) check out that branch. For the original setup, see the [main branch guide](https://github.com/perrccs/aegis-soc/blob/0d8e3f37abbdc7571a0e229147d682a71e79d7ad/README.md).

**A single-host security monitor that can spend a quiet day without making a single model request.**

Five SSH logins fail. The sixth succeeds. An administrator may have finally picked the right key. Someone else may have just gained access. AEGIS saves the sequence for review, assigns it a risk score and, if you have enabled live inference, can ask NVIDIA for a short assessment. The person investigating still gets to decide what happened.

AEGIS runs as one Go process. It receives CrowdSec alerts over HTTP, checks the local SSH journal, keeps a file-backed review queue and exposes Prometheus metrics. The default configuration needs no external database or API key.

[Try the lab](#run-locally) · [Follow an incident](#six-logins-in-four-minutes) · [Connect CrowdSec](#connect-crowdsec) · [Control AI spending](#when-nvidia-gets-a-request) · [Troubleshoot](#when-something-looks-wrong)

> [!IMPORTANT]
> **Development status** — The webhook, SSH journal reader, local scoring, CLI and optional NIM worker are implemented. CrowdSec runs separately. Vigil case creation is planned. AEGIS does not execute model output or enforce firewall decisions.

## Pick a starting point

| If you want to… | Start here |
| --- | --- |
| See the whole system work without credentials | [Run locally](#run-locally) |
| Understand why an alert scored 80 | [How scoring works](#how-scoring-works) |
| See what stays on the host | [What leaves the machine](#what-leaves-the-machine) |
| Keep an older machine responsive | [Limit resource usage](#limit-resource-usage) |
| Inspect a real event without dumping the queue | [Review alerts locally](#review-alerts-locally) |
| Understand how Vigil fits into the design | [Three projects with different jobs](#three-projects-with-different-jobs) |
| Work on the Go code | [Developer map](#developer-map) |

## Three projects with different jobs

The long-term design connects two upstream projects through a small decision layer. Each service keeps its own configuration, lifecycle and storage.

| Project | Job | Where the connection stands |
| --- | --- | --- |
| [CrowdSec](https://github.com/crowdsecurity/crowdsec) | Detect behavior in logs and HTTP traffic. Its remediation components enforce decisions. | Configure its HTTP notification plugin to deliver one normalized alert at a time. |
| **AEGIS** | Score alerts, look for related events, maintain a review queue and decide whether a model request is worth making. | This repository builds and runs the service. |
| [Vigil](https://github.com/Vigil-SOC/vigil) | Organize findings, cases, investigations and approvals. | A future adapter could open a case for a human reviewer. No case data goes to Vigil today. |

```mermaid
flowchart TD
    C[CrowdSec Security Engine] --> H[HTTP notification]
    C --> B[CrowdSec decisions and bouncer]
    H --> V[AEGIS webhook validation]
    J[Local SSH journal] --> S[Scheduled SSH check]
    V --> P[Allowlist and local scoring]
    S --> P
    P --> Q[(JSON event queue)]
    Q --> T[Periodic review]
    Q --> R[Operator CLI]
    T --> L[Local findings and metrics]
    T --> G{Eligible and within budget?}
    G -->|Yes, with key| N[NVIDIA NIM]
    G -->|No| R
    N -->|Advisory report| Q
    R -. Future case handoff .-> F[Vigil]
```

The independent CrowdSec path matters during maintenance. If you stop AEGIS to review an event, CrowdSec can continue its own detection and enforcement. Whether missed notifications get delivered again depends on the sender.

### Where Vigil would connect

At the [Vigil revision inspected for this guide](https://github.com/Vigil-SOC/vigil/blob/9148923fbed6232ee4f02cf0266e8a356ac3431d/core/api/v1/cases_router.py), the authenticated `POST /api/v1/cases` route accepts a title, a list of finding IDs and optional case details. That makes it a candidate for an explicit handoff after review.

A useful first adapter would store the Vigil case ID beside the AEGIS event, preserve access restrictions and avoid duplicate cases on retries. AEGIS event IDs are local integers. They cannot be substituted for Vigil finding IDs. The two systems need a deliberate mapping before that connection is ready.

## Run locally

This lab creates a fresh queue and uses documentation-only IP addresses. It disables the SSH reader for reproducible results and clears the model key in the service process. No CrowdSec installation, real login attempts or cloud credentials are needed.

**Tools** — Linux, Bash, Git, Go 1.26 or newer and curl. The native build is the supported path for this walkthrough. The Compose file currently references a missing Dockerfile.

### 1. Build the binary

```bash
git clone --branch improve-ingestion https://github.com/perrccs/aegis-soc.git
cd aegis-soc
go version
./scripts/build.sh
```

Already have this branch checked out? Run the build script from your existing checkout. It writes `./aegis-soc`.

### 2. Start an isolated exercise

In terminal A, from the repository root, run the following block. The temporary directory stays available after Ctrl+C so you can inspect the records.

```bash
lab=$(mktemp -d)
printf 'Lab directory for terminal B: %s\n' "$lab"
cat > "$lab/config.json" <<EOF
{
  "listen_addr": "127.0.0.1:18080",
  "crowdsec_webhook_addr": "127.0.0.1:19001",
  "queue_path": "$lab/events.json",
  "scan_interval": "10s",
  "scan_ssh_journal": false,
  "nim_api_key": ""
}
EOF
NIM_API_KEY='' ./scripts/run.sh --config "$lab/config.json"
```

These ports belong to the lab. Normal installations use `8080` and `9001`. If a lab port is occupied, change it in both the temporary configuration and the commands below.

### 3. Send four alerts

Open terminal B in the same repository. Set `lab` to the directory printed in terminal A. Run all four requests within ten minutes.

```bash
read -r -p 'Lab directory from terminal A: ' lab
for scenario in login-anomaly login-anomaly session-change session-change
do
  curl -sS -o /dev/null -w '%{http_code}\n' \
    -H 'Content-Type: application/json' \
    -d "{\"source_ip\":\"192.0.2.10\",\"severity\":\"high\",\"scenario\":\"$scenario\"}" \
    http://127.0.0.1:19001/webhooks/crowdsec
done
./scripts/run.sh --config "$lab/config.json" pending
```

Expect four `202` responses. Each means the queue accepted an event. The table below shows the important columns on a fresh run.

| ID | Scenario | Risk | Decision | Why |
| --- | --- | ---: | --- | --- |
| 0 | login-anomaly | 60 | `below_threshold` | One high alert |
| 1 | login-anomaly | 60 | `below_threshold` | A repeated label adds no evidence |
| 2 | session-change | 80 | `flagged` | A second scenario appears for the same IP |
| 3 | session-change | 80 | `cooldown` | The evidence remains visible while repeat escalation is suppressed |

**The interesting row is ID 3.** It keeps its score of 80. The cooldown changes what AEGIS does with the evidence, while preserving what the operator can see.

### 4. Inspect the evidence

```bash
./scripts/run.sh --config "$lab/config.json" show 2
curl -fsS http://127.0.0.1:18080/metrics | grep '^aegis_'
```

Look for `aegis_alerts_total 4`, `aegis_escalations_total 4` and `aegis_ai_flagged_total 1`. After the next ten-second scan, expect a scan finding as well. There should be no NIM request counter in this fresh, keyless process.

### 5. Close the loop

Stop terminal A with Ctrl+C. In terminal B, mark only the synthetic event you inspected as reviewed.

```bash
./scripts/run.sh --config "$lab/config.json" review 2
./scripts/run.sh --config "$lab/config.json" pending
./scripts/run.sh --config "$lab/config.json" show 2
```

Three pending rows remain. The original event still exists with `status` set to `reviewed`. You can restart the service against the same file and see the same review state. Restarting resets the in-memory metrics.

## Six logins in four minutes

Imagine the following sequence on a host using the default 15-minute timer. These times are illustrative. The service schedules checks relative to its startup time.

| Time | Observation | What AEGIS can infer |
| --- | --- | --- |
| 09:00 | A scan finishes with no pending findings | Nothing requires a request |
| 09:03–09:06 | Five SSH authentications fail from the same source | A burst of failures is worth recording |
| 09:07 | An SSH authentication succeeds from that IP | The sequence warrants closer attention |
| 09:15 | The next scan reads the sequence | One critical SSH event can enter the queue at risk 90 |
| 09:15 | The worker evaluates the event | A key, eligible mode and budget can permit one assessment |
| 09:30 | The journal window overlaps the previous check | The stored journal cursor prevents saving the same evidence again |

If all six messages arrive before the first scan, the reader can produce a single critical event. If an earlier scan already recorded the failed attempts, a later scan may add the success as a separate event. The earlier record is still useful.

### What a human should check

1. **Which account authenticated?** Review the original journal privately. The stored AEGIS summary deliberately omits the username.
2. **Was the access expected?** Compare the time with scheduled maintenance and the account owner's activity.
3. **Could several people share that address?** A VPN exit or office gateway can make unrelated sessions appear connected.
4. **What happened next?** Check the host's own session and audit records before deciding whether containment is warranted.

The SSH reader groups messages by IP. It does not establish that the failures and the success involved the same person or account. A risk score is a review priority. A score of 90 does not mean a 90% probability of compromise.

## How scoring works

### The first decision happens before scoring

| Input | Stored outcome | Review queue |
| --- | --- | --- |
| Allowlisted webhook source | Level 0, `recorded` | No |
| `info` or `low` webhook | Level 0, `recorded` | No |
| `medium`, `high` or `critical` webhook from another IP | Level 1, `pending` | Yes |
| Allowlisted SSH source | Skipped by the journal reader | No |
| Matching SSH pattern from another IP | Level 1, `pending` | Yes |

Review the sample allowlist before use. The policy compares individual IPs, including normalized IPv4-mapped IPv6 addresses. It does not expand CIDR ranges. AEGIS allowlisting has no effect on CrowdSec's own decisions.

### Three clocks answer three questions

| Default | Question | Behavior |
| --- | --- | --- |
| 10 minutes | Are these alerts related? | Compare different scenario labels from the same IP when a new event arrives. |
| 15 minutes | What deserves another look? | Read the SSH journal, group pending events, then consider eligible events for NIM. The first check runs at startup. |
| 1 hour | Have we already acted on this source? | Suppress repeat flags and independently limit live investigations for the same IP. |

A single medium, high or critical event starts at **40, 60 or 90**. Two different scenario names from the same IP within the correlation window raise the score when at least one is high or critical. The new event scores 80, or 100 when the incoming event is critical. Scenario comparison ignores case. A change in the message alone adds no points.

The default threshold is 80. A critical alert can break through an earlier noncritical **local flag** cooldown. A recent **live reservation** for the same IP still blocks a second request during its cooldown.

### Why an event can appear in a scan without qualifying for AI

The periodic check groups pending events by IP across the longer of one hour or one scan interval. It logs a finding when it sees any of these patterns.

- At least one critical alert.
- A high alert and at least two distinct scenarios.
- At least three events covering two or more scenarios.

Consider three medium alerts across two scenarios over 45 minutes. The local scanner can surface that pattern even though none of those alerts individually reached 80. The scanner does not rewrite their risk scores. That distinction keeps the operator informed without giving every interesting pattern a model budget.

A scan logs the **latest event ID** for a qualifying source. In the four-alert lab, that is ID 3. The actual flag belongs to ID 2. Check the neighboring rows before interpreting the latest one in isolation.

## Connect CrowdSec

The receiver accepts **one JSON object per POST** at `http://127.0.0.1:9001/webhooks/crowdsec`. Keep requests at or below 64 KiB.

```json
{
  "scenario": "example-authentication-alert",
  "source_ip": "192.0.2.10",
  "severity": "medium",
  "message": "Optional local context"
}
```

| Field | Contract |
| --- | --- |
| `scenario` | Required nonempty string. Use a stable label rather than a unique ID per delivery. |
| `source_ip` | Required plain IPv4 or IPv6 address. Omit ports, zone suffixes and CIDR masks. |
| `severity` | Required. Accepts `info`, `low`, `medium`, `high` and `critical`. Case and surrounding whitespace are normalized. |
| `message` | Optional string. Saved locally as `payload`. Avoid secrets. |
| `timestamp` | An optional string is accepted. AEGIS uses its own receipt time for correlation. |

### The array trap

CrowdSec's [HTTP notification example](https://github.com/crowdsecurity/crowdsec/blob/c3a73287ec372692d031e4f87176f9ccdb10ed1f/cmd/notification-http/http.yaml) serializes a list. Even a list containing one alert is still a JSON array. Sending it unchanged causes HTTP 400 at the AEGIS receiver.

The following example is for a **same-host, IP-only test profile**. The [CrowdSec broker](https://github.com/crowdsecurity/crowdsec/blob/c3a73287ec372692d031e4f87176f9ccdb10ed1f/pkg/csplugin/broker.go) chunks alerts according to `group_threshold`. Keep that value at one when using this template.

```yaml
type: http
name: aegis_local
log_level: info
group_threshold: 1
format: |
  {{- range . -}}
  {"scenario":{{ .Scenario | toJson }},"source_ip":{{ .Source.IP | toJson }},"severity":"medium"}
  {{- end -}}
url: http://127.0.0.1:9001/webhooks/crowdsec
method: POST
headers:
  Content-Type: application/json
```

1. Add the definition to the HTTP notification configuration for your CrowdSec installation. Preserve any existing notifications.
2. Reference `aegis_local` in the notifications list of the intended CrowdSec profile. Limit it to alerts that have a source IP and scenario.
3. Verify that the rendered body matches the contract above. Check that the notification arrives in `pending` and the webhook counter increases.
4. Decide how to map real scenarios to severity before enabling live inference. The sample assigns **medium to every delivery**. It intentionally leaves criticality decisions to the operator.

Use [CrowdSec's notification documentation](https://docs.crowdsec.net/docs/notification_plugins/intro/) for installation-specific paths and profile controls. When CrowdSec runs inside a container, its loopback address usually refers to that container. Plan connectivity before changing either listener.

> [!WARNING]
> Neither AEGIS HTTP endpoint authenticates callers. A sender can supply its own severity and IP. Keep both listeners on loopback or behind an authenticated, access-controlled intermediary. Only grant webhook access to trusted senders, particularly when a model key is present.

## Read the SSH journal

The default reader uses `journalctl` to query `sshd`, `sshd-session` and `sshd-auth`. Check visibility as the account that runs AEGIS.

```bash
journalctl --no-pager -n 5 _COMM=sshd _COMM=sshd-session _COMM=sshd-auth
```

The output may contain private account and network information. Keep it on the host. If you expect SSH messages but see none, verify journal access and the actual service names. An empty result alone cannot prove the host was quiet.

- **Coverage** — Standard English OpenSSH failed and accepted messages for password, public-key and keyboard-interactive PAM authentication.
- **Window** — The longer of 30 minutes and two scan intervals, up to 5,000 recent entries per read.
- **Deduplication** — The journal cursor of the final piece of evidence is stored with the event. A later burst with a new cursor may produce a new event.
- **Limitations** — Long downtime, unusually high volume, localized messages and alternate logging formats can leave gaps. The reader does not inspect every system service.

Set `scan_ssh_journal` to `false` on hosts without a readable systemd journal. The CrowdSec receiver and pending-event checks can still run.

## When NVIDIA gets a request

The model worker runs as part of the scheduled check. The webhook returns after saving the event. It never waits for a model response.

### Choose a mode

| Goal | Configuration | Result |
| --- | --- | --- |
| Run locally | Empty JSON key and no `NIM_API_KEY` in the environment | Local scores, flags and scheduled checks |
| Estimate demand | `ai_activation.shadow_mode` set to `true` | Simulated reservations and `would_activate` decisions |
| Request assessments | Valid key, activation enabled, shadow off and `normal` or `economy` resource mode | Eligible pending events can reach the configured endpoint |
| Pause model traffic | `resource_mode` set to `offline` or `critical` | Keep local collection and scans running |
| Disable arrival scoring | `ai_activation.enabled` set to `false` | Manual queue and periodic local checks remain available |

Shadow mode models demand at arrival. The live worker rechecks pending status, budget and eligibility at scan time. Treat a week of shadow results as a planning estimate.

### Follow one request through the checks

1. The worker sorts recent pending events by descending risk. It processes one request at a time.
2. The event must be `flagged`, come from CrowdSec or the SSH reader, and still pass the current allowlist.
3. Its score must meet **both** the configured threshold and a hard floor of 80. Setting the local threshold to 60 does not authorize a live request at 60.
4. The queue checks for an existing attempt, a recent reservation for the IP and enough remaining daily allowance.
5. AEGIS writes a reservation to disk **before** sending the summary. A storage failure prevents the request.
6. A successful assessment is saved under `investigation.report`. The event remains pending until a person reviews it.

### Budget arithmetic you can check

| Example | Daily allowance | Reservation per attempt | Maximum attempts per UTC day |
| --- | ---: | ---: | ---: |
| Sample settings | 20,000 | 5,000 | 4 |
| One assessment per day | 5,000 | 5,000 | 1 |
| Allowance smaller than one reservation | 4,999 | 5,000 | 0 |

The calculation uses whole reservations. A small reply does not release the unused portion. The client requests a maximum of 512 output tokens. Live configuration requires a reservation of at least 1,024 tokens per attempt. These controls bound attempts within a queue file. Use the provider's usage records for actual token counts and costs.

A failed or interrupted attempt keeps its reservation. The same event is never retried automatically. Three consecutive client failures pause requests for 30 minutes. The circuit breaker lives in memory. Reservations survive a restart because they are stored in the queue. Switching files or restoring an older snapshot can remove that history.

## What leaves the machine

The NIM worker constructs a short assessment prompt from a fixed set of fields. A representative summary might read as follows.

> SSH authentication failures followed by successful authentication. Severity critical. Risk 90/100. One pending event from this source. Multiple scenarios false.

| Included in the assessment prompt | Retained locally or omitted from the prompt |
| --- | --- |
| Generic event category | Raw webhook messages and SSH journal lines |
| Severity and risk | Source IPs and hostnames |
| Count of pending events from this IP | Usernames and exact scenario labels |
| Whether scenarios differ | Queue file, local event IDs and journal cursors |

The configured provider receives the model name, authentication credential and ordinary connection metadata. Check `NIM_BASE_URL` before supplying a key. A custom endpoint receives the credential too. Keep the key out of Git and shell history. Use a private service environment or secret manager.

The report is advisory. AEGIS does not execute shell commands from it, ban an IP because of it or forward it to Vigil. If you share an event for review, inspect the entire local record first. The local payload can contain much more detail than the model received.

## Configure a real host

Keep the sample file under version control and store machine-specific overrides in the ignored local file. The first command preserves a local file if one already exists.

```bash
test -e configs/aegis.local.json || cp configs/aegis.json configs/aegis.local.json
chmod 600 configs/aegis.local.json
```

The runner prefers `configs/aegis.local.json` over [the sample](https://github.com/perrccs/aegis-soc/blob/improve-ingestion/configs/aegis.json). An explicit `--config` wins. Each file loads over Go's built-in defaults. The runner does not merge both JSON files. Nonempty `NIM_API_KEY`, `NIM_MODEL` and `NIM_BASE_URL` environment values override their JSON counterparts.

| Setting | Sample value | What to verify |
| --- | --- | --- |
| `listen_addr` | `127.0.0.1:8080` | Can your local metrics collector reach it? |
| `crowdsec_webhook_addr` | `127.0.0.1:9001` | Does the notification target use this host and port? |
| `queue_path` | `data/events.json` | Is the parent directory private, writable and on persistent storage? |
| `scan_interval` | `15m` | How long can you wait for journal findings? Minimum accepted interval is one second. |
| `scan_ssh_journal` | `true` | Can this service account see SSH authentication records? |
| `resource_mode` | `normal` | Should live requests be allowed on this machine? |
| `ai_activation.minimum_risk_score` | `80` | Which events should receive an immediate flag? |
| `ai_activation.correlation_window` | `10m` | How far apart can two related labels arrive? |
| `ai_activation.duplicate_cooldown` | `1h` | When can one IP qualify again? |
| `ai_activation.daily_token_budget` | `20000` | How many full reservations fit in one UTC day? |
| `token_budget_per_incident` | `5000` | This setting belongs at the top level of the JSON file. |

Restart after changing configuration. The runner switches to the repository root, so relative queue paths resolve there. If you run the binary directly from a service manager, set a working directory or use absolute paths. Check your provider account for an available model before enabling NIM.

## Review alerts locally

The CLI operates on the queue selected by the same configuration as the service. Use the same `--config` argument for every command when working with a custom file.

| Command | What it does | While running? |
| --- | --- | --- |
| `./scripts/run.sh pending` | Show up to 20 pending alerts, oldest first | Yes |
| `./scripts/run.sh pending 50` | Adjust the display limit from 1 to 1,000 | Yes |
| `./scripts/run.sh show 2` | Print the complete event, including any assessment | Yes |
| `./scripts/run.sh review 2` | Mark a pending event reviewed and update its timestamp | Stop the writer first |

### Read the different kinds of state

An event can simultaneously be `pending`, `flagged` and `complete`. Each word answers a different question.

| Field | Question | Example |
| --- | --- | --- |
| `status` | Has a person finished reviewing the event? | `pending` |
| `ai_decision` | What did the arrival policy decide? | `flagged` |
| `investigation.state` | What happened to the provider request? | `complete` |
| `investigation.report` | What assessment came back? | Text for a human reviewer |

An absent investigation means no attempt has been saved for that event. A `reserved` state can mean a request is in flight or the process stopped before saving the result. A `failed` state leaves the evidence available for manual review.

### Why review needs a maintenance window

The service holds an exclusive writer lock on a sibling `.lock` file. Read-only commands open the most recent saved snapshot. A separate process editing the snapshot while the service still holds an older in-memory copy could lose changes.

Pause upstream notification delivery where practical, stop AEGIS, review the intended IDs, then restart and verify the receiver. Leave the lock file in place. Linux releases the lock when the writer exits. Marking a record reviewed does not delete its history or free disk space.

## Monitor the monitor

Read the endpoint on a normal installation with the following command.

```bash
curl -fsS http://127.0.0.1:8080/metrics | grep '^aegis_'
```

Counters appear on first use and reset when the process restarts. Compare changes over the same time window. A missing counter on a fresh process can simply mean that event has never occurred.

| Counter | What it tells you |
| --- | --- |
| `aegis_alerts_total` | Webhook events saved successfully |
| `aegis_escalations_total` | Webhook events routed to level 1 |
| `aegis_ai_flagged_total` | Webhook events flagged by the live-mode arrival policy |
| `aegis_ai_cooldown_total` | Webhook escalations suppressed by the local cooldown |
| `aegis_queue_errors_total` | Webhook writes that failed |
| `aegis_scans_total` | Periodic checks that reached the local findings stage |
| `aegis_scan_findings_total` | Findings logged for a new or changed source group |
| `aegis_journal_findings_total` | SSH findings saved from the journal |
| `aegis_journal_errors_total` | Journal collection or storage errors |
| `aegis_nim_requests_total` | Live assessment attempts after reservation |
| `aegis_nim_errors_total` | Failed assessment calls |

**A useful weekly question** — How many requests did we make, and how many reports changed a reviewer's decision? The first number comes from metrics. The second requires reading a sample of the cases. A high escalation count alone says very little about model spending.

## Limit resource usage

Measure CPU, available memory and disk usage before enabling additional services.

```bash
free -h
vmstat 1 5
ps -C aegis-soc -o pid,pcpu,rss,etime
du -h data/events.json
df -h data
```

Start with the receiver and local checks. Measure again during a busy period. Look at available memory, the later swap-in and swap-out samples, process RSS and free disk space. Add heavier services one at a time so you can identify what changed.

### The real cost of a quiet model

Even when model traffic is zero, each accepted alert costs local CPU, memory and disk I/O. The current queue keeps every event in memory and writes a full replacement snapshot on each change. Ingestion cost grows with history. A CLI display limit of ten still loads the file.

- Keep enough free space for the current file, a replacement and expected growth.
- Use one writer per file. Keep private backups outside the repository.
- Plan a maintenance window before the snapshot becomes slow to rewrite.
- Preserve unresolved events and recent investigation reservations when planning an archive. A fresh file starts with fresh IDs and spending history.
- Follow the [queue maintenance guide](https://github.com/perrccs/aegis-soc/blob/improve-ingestion/RECOMMENDATIONS.md#protect-the-queue) for backup and restoration steps.

There is no automatic expiration. A future storage migration should preserve review status, journal cursors, reservations and case references along with the event payload.

## When something looks wrong

<details>
<summary><strong>The receiver responds with HTTP 400, 405 or 413.</strong></summary>

Check the method and rendered body. Use POST, send one object, keep it within 64 KiB and supply all three required fields. A common mistake is copying the default CrowdSec array template unchanged. HTTP 500 points to an enqueue failure. Check disk space and directory permissions.

</details>

<details>
<summary><strong>I see a critical alert but no NVIDIA report.</strong></summary>

Start with `show ID`. Check the decision, current review status and any existing reservation. Verify that the event is recent enough for the next scan, that the service has a key and that shadow mode is off. Check resource mode, provider model availability, remaining daily allowance and source cooldown. A high score alone does not guarantee a request.

</details>

<details>
<summary><strong>The scans counter grows but no SSH events appear.</strong></summary>

Scans run even if journal reading is disabled or fails. Inspect the journal error counter and service logs. Verify permissions with the actual service account. A successful read of four failures is still below the five-failure rule. Do not generate real failed logins to test the detector. The repository includes synthetic fixtures.

</details>

<details>
<summary><strong>The service says the queue is in use.</strong></summary>

Look for a running AEGIS process using the same configuration. Check whether a service manager restarted it automatically. Avoid deleting the lock file. Starting a second writer on a new lock inode can defeat the protection.

</details>

<details>
<summary><strong>Port 9001 is already in use.</strong></summary>

Use `ss -ltn` to check local listeners. Change `crowdsec_webhook_addr` in your local JSON to a free loopback port and update the sender. Changing `listen_addr` moves the metrics endpoint instead.

</details>

## Developer map

Follow one event through the code in this order.

| Stop | Source | Question to ask |
| --- | --- | --- |
| 1 | [Entry point](https://github.com/perrccs/aegis-soc/blob/improve-ingestion/cmd/integration/main.go) | Which config, lock and listeners are active? |
| 2 | [Webhook](https://github.com/perrccs/aegis-soc/blob/improve-ingestion/internal/ingestion/ingestion.go) and [SSH reader](https://github.com/perrccs/aegis-soc/blob/improve-ingestion/internal/scheduler/journal.go) | Which inputs become events? |
| 3 | [Policy](https://github.com/perrccs/aegis-soc/blob/improve-ingestion/internal/policy/policy.go) | Is the source eligible for escalation? |
| 4 | [Scheduler](https://github.com/perrccs/aegis-soc/blob/improve-ingestion/internal/scheduler/scheduler.go) | Why did this event receive its score? |
| 5 | [Queue](https://github.com/perrccs/aegis-soc/blob/improve-ingestion/internal/queue/queue.go) | What happens when a snapshot write fails? |
| 6 | [Periodic scanner](https://github.com/perrccs/aegis-soc/blob/improve-ingestion/internal/scheduler/scan.go) | Which patterns deserve a local finding? |
| 7 | [Investigation worker](https://github.com/perrccs/aegis-soc/blob/improve-ingestion/internal/scheduler/investigate.go) and [reservations](https://github.com/perrccs/aegis-soc/blob/improve-ingestion/internal/queue/investigation.go) | Can a paid attempt proceed? |
| 8 | [NIM client](https://github.com/perrccs/aegis-soc/blob/improve-ingestion/internal/nim/nim.go) | What is sent, bounded and validated? |
| 9 | [Review CLI](https://github.com/perrccs/aegis-soc/blob/improve-ingestion/cmd/integration/review.go) | How does an operator see the result? |

### Run the checks

Use a Linux Go environment with a C compiler for the race detector. The [live worker tests](https://github.com/perrccs/aegis-soc/blob/improve-ingestion/internal/scheduler/live_test.go) use an in-process HTTP server and synthetic authentication messages. They do not require paid credentials.

```bash
go test -race -count=1 ./...
go vet ./...
./scripts/build.sh
```

### What would make the next release useful?

- **Better evidence for humans** — Link all contributing event IDs to a scan finding so a reviewer can reconstruct a sequence without searching neighboring rows.
- **Bounded storage** — Add retention rules that preserve unresolved cases and active reservation history. Test upgrades and rollback against existing JSON queues.
- **A verified CrowdSec profile** — Exercise the notification template against an installed engine with IP and non-IP scenarios, grouped deliveries and sender retries.
- **An explicit Vigil handoff** — Give an operator a way to create a restricted case, record the returned ID and safely repeat a failed handoff.

Until those pieces ship, the quickest way to understand AEGIS is the four-alert lab. Change one scenario name back to the original, repeat the exercise with a fresh queue and watch what happens to the third row.
