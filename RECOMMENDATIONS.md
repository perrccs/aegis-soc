# ALYA setup and optimization

[quick start](README.md) · [sample JSON](configs/alya.json) · [access controls](SECURITY.md)

## start with one host

i'd start with the Go binary and CrowdSec on one box. keep the bouncer running on its own. i wanna be able to restart ALYA without taking the firewall down with it

run the [isolated lab](README.md#run-locally), then [verify delivery and case access](docs/verification.md) before enabling real notifications

ALYA needs to write to its queue folder. it doesn't need root for that

### make local settings survive updates

run this from the repo root. already made a local config? the first line leaves it alone

```bash
test -e configs/alya.local.json || cp configs/alya.json configs/alya.local.json
chmod 600 configs/alya.local.json
```

edit the local file, then restart with `./scripts/run.sh`. Git ignores this file. the script uses it in preference to the sample. an explicit `./scripts/run.sh --config /absolute/path/to/config.json` takes priority. the runner resolves relative queue paths from the repo root. the binary reads JSON only

| setting | recommendation |
| --- | --- |
| `allowlist` | the sample allowlists only IPv4 loopback. review any local overrides. use individual IP addresses. CIDR ranges are unsupported. matches still get recorded and affect only ALYA routing. |
| `crowdsec_webhook_addr` | keep `127.0.0.1:9001` for a local sender. A container has its own loopback unless it shares the host network. |
| `listen_addr` | keep `127.0.0.1:8088` for local metrics. use an authenticated proxy for remote access. |
| `queue_path` | use a private local directory and one writer per file. leave the adjacent `.lock` file in place. Linux releases the lock when the writer exits. avoid shared storage. |
| `resource_mode` | leave `normal` for the initial test. in `critical` and `offline` the scheduler records deferral for qualifying alerts. events still accumulate. the current level 1 path behaves the same in `economy` and `normal`. |

set `ALYA_PROVIDER_DIR=off` during local tests. follow the [security setup](SECURITY.md) for the dashboard and CrowdSec credentials

## tune local checks

i'd leave `scan_interval` at the default `15m` to start. you can go down to `1s` for testing tho. the lookback is one hour or one interval, whichever is longer. watch `alya_scans_total` for completed checks and `alya_scan_findings_total` for findings. an unchanged finding stays quiet until restart. A new pending alert from that source can trigger another log entry

existing local JSON files override the sample. set `ai_activation.shadow_mode` to false for immediate local flags. verify with two high alerts from one source using different scenarios. the second should say `flagged` on a fresh queue. use a fresh queue and no key for this test

### host checks

for a new server use the [full installer](docs/sensors.md#install-the-stack). for multiple matching machines prepare a [reusable kit](docs/sensors.md#one-download-for-several-servers). keep ClamAV separate

use the [host monitoring guide](docs/host-monitoring.md) to verify file integrity, host journal reports and TCP pressure checks after upgrades. all three default on. follow the [sensor setup guide](docs/sensors.md) for runtime and network coverage, offline installs and rule updates. verify the first baseline against a trusted deployment. monitor critical findings and coverage warnings independently of AI

### SSH journal checks

set `scan_ssh_journal` and `scan_host_journal` to false on hosts without systemd. otherwise the service user needs permission to read the SSH service journal. check visibility as that user with `journalctl -n 5 _COMM=sshd _COMM=sshd-session _COMM=sshd-auth`. missing access may look like an empty journal. avoid running ALYA as root

each scan reads up to 5,000 recent SSH entries over the longer of 30 minutes and two scan intervals. it recognizes standard English OpenSSH password, public-key and keyboard-interactive PAM messages. it groups attempts by IP, ignores allowlisted sources and skips already stored journal cursors. high volume or long downtime can leave gaps. monitor `alya_journal_findings_total` and `alya_journal_errors_total`

### model setup and spending limits

choose a [provider profile](README.md#choose-a-model-provider) for a compatible hosted or local model. start with a synthetic queue and confirm the host in main chat. for a local model, check response time against the 30-second timeout before enabling automatic reviews. A slow model can still consume compute after the client disconnects

use a separate profile and a scoped key for each remote service. see [credential safety](SECURITY.md#model-credentials)

on startup and every scan after that, one worker goes through recent pending alerts, riskiest first. only `flagged` events at or above both 80 and the configured threshold qualify. broader periodic pattern matches alone stay local. offline, critical resource mode, disabled activation and shadow mode prevent live requests. previously flagged events can qualify on restart

the model receives a generic event category, severity, score, same-source event count and whether scenarios differ. IPs, raw messages, scenario strings and user names stay local. view `investigation.report` with `./scripts/run.sh show ID`. validate the advice independently

routine chat defaults to six attempts per UTC day across the queue. set `ai_activation.daily_request_limit` to adjust it. automatic investigations and manual follow-ups on active high-risk events have no daily cap. the default eligibility window is one hour. reviewed events lose the exemption. provider billing and rate limits still apply. restrict webhook access because forged alerts can generate costs

the automatic worker records one reservation per attempt and observes a per-IP cooldown. the first critical escalation can pass an earlier noncritical cooldown. the global request interval still applies. A failed or interrupted request keeps its reservation and is never retried automatically. three consecutive failures pause requests for 30 minutes. changing queue files resets the history. monitor `alya_model_requests_total` and `alya_model_errors_total`

### tuning automatic review

watch `alya_automatic_deferred_total` alongside `alya_model_requests_total`. frequent deferrals during bursts indicate that assessments are arriving faster than the worker can process them. check whether repeated low-value scenarios need [manual review rules](README.md#handling-alert-bursts) before reducing the interval. configure spending controls with the provider. request spacing alone can't bound the daily bill

### optional shadow simulation

set `ai_activation.shadow_mode` to true to simulate a budget for a week. use the README example, then send another high alert with the same IP and a different scenario. on a fresh queue the second event should say `would_activate`. repeating it immediately should say `cooldown`. use synthetic data in a separate test queue so it doesn't affect your operational estimates

- compare `alya_ai_would_activate_total` with `alya_escalations_total` over the same period. the latter counts all manual escalations. inspect `below_threshold`, `cooldown`, `deferred` and `budget_exhausted` decisions for missed incidents before raising the threshold
- tune `minimum_risk_score`, `correlation_window` and `duplicate_cooldown` in the local JSON. the engine uses receipt time. distinct scenario names from a shared IP can describe unrelated activity. review sender mappings and NAT traffic before trusting the signal
- each simulated activation reserves the full `token_budget_per_incident`. the daily allowance resets at midnight UTC. cooldowns and reservations survive restarts and manual review through the queue file. switching to a fresh file resets this history. metrics reset on restart
- set `ai_activation.enabled` to false to turn off scoring. periodic local checks run independently. this also disables live inference

## measure before adding services

track changes in queue size, memory pressure and delivery latency over a representative traffic window

```bash
free -h
vmstat 1 5
ps -C alya -o pid,pcpu,rss,etime
du -h data/events.json
df -h data
curl -u viewer -fsS http://127.0.0.1:8088/metrics
```

- **Memory** — compare available memory and process RSS (KiB). check the later `vmstat` rows for sustained swap traffic in `si` and `so`. existing swap usage alone can't tell you whether the host is struggling now
- **Disk** — record queue size and free space daily. each change writes a complete replacement while the old snapshot still exists. reserve room for both files, growth and other host writes
- **Load** — add one component at a time. if sustained swapping or webhook latency rises, pause the latest addition and repeat the measurements
- **Alert volume** — compare increases in `alya_alerts_total` and `alya_escalations_total` over the same interval. investigate noisy scenarios upstream. allowlisting a source leaves its disk cost unchanged

## readiness failures

poll [service health](README.md#service-health) from a separate local monitor. treat timeouts and HTTP 503 as reasons to investigate. avoid automatic restarts on storage warnings. A partial snapshot blocks startup. enable `require_existing_state` after provisioning to cover loss of the entire volume

- **Scan overdue** — check the clock, process load, available storage and service logs. on startup allow the first scan to finish
- **SSH collection failed** — check journal access under the service account and look for storage errors. verify a known event against the actual journal
- **Queue or audit changed** — keep CrowdSec enforcement running. pause notification delivery if possible, stop ALYA and preserve both the active and moved files. check for log rotation, a restore, permission changes or another writer. identify the authoritative snapshot and its matching audit history and credentials before restarting. never clear the audit log to silence a warning
- **Write failed** — check free space, ownership and filesystem errors. A directory sync failure after replacement leaves the latest snapshot visible with uncertain durability. writes stop. check the disk and inspect the snapshot, reservations and external deliveries before restarting. after repair, verify successful delivery and readiness. reconcile missed events with CrowdSec. ALYA can't guarantee that the sender will retry

## protect the queue

the service and each review command load the entire snapshot into memory. the list limit only controls output. marking events reviewed doesn't reclaim space. there is no automatic expiration or deduplication. repeated deliveries create separate records. A growing queue increases memory use and the cost of every write

1. before maintenance, pause notification delivery and account for alerts the sender may need to replay. stop ALYA. leave CrowdSec enforcement running
2. Copy the stopped queue, its `.host-state` baseline if enabled, its audit log and the associated private credentials to protected backup storage. verify the copy with `cmp` and keep it under the same access controls as the original. Messages can contain sensitive log data
3. to intentionally start a new queue, use a fresh path and provision it once with `require_existing_state` disabled. re-enable the setting and update sender credentials. verify a test alert before resuming delivery. archived pending events remain in the old file and IDs can repeat across files
4. to restore a snapshot, stop the service and point `queue_path` back to a verified copy. preserve newer events separately. ALYA doesn't merge snapshots

if snapshot writes become a bottleneck, prioritize retention and a transactional store such as SQLite before adding more workers. keep a single writer until the storage layer supports concurrency across processes

## troubleshooting

| symptom | first check |
| --- | --- |
| connection refused | check the selected config, startup errors and port ownership with `ss -ltn`. |
| port 9001 already in use | set `crowdsec_webhook_addr` to an unused address such as `127.0.0.1:19001` in the local JSON, restart and update the sender URL to match. |
| HTTP 400 | compare the body with the README example. check for arrays, missing severity or an IP with a port. |
| HTTP 405 or 413 | use POST and keep each body at or below 64 KiB. |
| HTTP 500 | check directory permissions and disk space. look for `alya_queue_errors_total` on the metrics endpoint. |
| empty metrics | counters appear on first use and reset on restart. send one valid test event. |
| events stay pending | use the [local review commands](README.md#review-alerts-locally). local checks leave review status unchanged. |
