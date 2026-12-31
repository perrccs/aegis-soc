# AEGIS setup and optimization

[Quick start](README.md) · [Sample JSON](configs/aegis.json) · [Access controls](SECURITY.md)

## Start with one host

Start with the native Go binary and a local CrowdSec installation. Keep the bouncer running independently so stopping AEGIS for maintenance leaves enforcement in place. Run the [isolated lab](README.md#run-locally), then [verify delivery and case access](docs/verification.md) before enabling real notifications.

Run AEGIS as an unprivileged user with write access to the queue directory.

### Make local settings survive updates

Run these commands from the repository root. The copy step preserves an existing override.

```bash
test -e configs/aegis.local.json || cp configs/aegis.json configs/aegis.local.json
chmod 600 configs/aegis.local.json
```

Edit the local file, then restart with `./scripts/run.sh`. Git ignores this file. The script uses it in preference to the sample. An explicit `./scripts/run.sh --config /absolute/path/to/config.json` takes priority. The runner resolves relative queue paths from the repository root. The binary reads JSON only.

| Setting | Recommendation |
| --- | --- |
| `allowlist` | The sample allowlists only IPv4 loopback. Review any local overrides. Use individual IP addresses. CIDR ranges are unsupported. Matches still get recorded and affect only AEGIS routing. |
| `crowdsec_webhook_addr` | Keep `127.0.0.1:9001` for a local sender. A container has its own loopback unless it shares the host network. |
| `listen_addr` | Keep `127.0.0.1:8088` for local metrics. Use an authenticated proxy for remote access. |
| `queue_path` | Use a private local directory and one writer per file. Leave the adjacent `.lock` file in place. Linux releases the lock when the writer exits. Avoid shared storage. |
| `resource_mode` | Leave `normal` for the initial test. In `critical` and `offline` the scheduler records deferral for qualifying alerts. Events still accumulate. The current level 1 path behaves the same in `economy` and `normal`. |

Set `AEGIS_PROVIDER_DIR=off` during local tests. Follow the [security setup](SECURITY.md) for the dashboard and CrowdSec credentials.

## Tune local checks

The default `scan_interval` is `15m`. The minimum is `1s` for testing. The lookback is one hour or one interval, whichever is longer. Watch `aegis_scans_total` for completed checks and `aegis_scan_findings_total` for findings. An unchanged finding stays quiet until restart. A new pending alert from that source can trigger another log entry.

Existing local JSON files override the sample. Set `ai_activation.shadow_mode` to false for immediate local flags. Verify with two high alerts from one source using different scenarios. The second should say `flagged` on a fresh queue. Use a fresh queue and no key for this test.

### Host checks

For a new server use the [full installer](docs/sensors.md#install-the-stack). For multiple matching machines prepare a [reusable kit](docs/sensors.md#one-download-for-several-servers). Keep ClamAV separate.

Use the [host monitoring guide](docs/host-monitoring.md) to verify file integrity, host journal reports and TCP pressure checks after upgrades. All three default on. Follow the [sensor setup guide](docs/sensors.md) for runtime and network coverage, offline installs and rule updates. Verify the first baseline against a trusted deployment. Monitor critical findings and coverage warnings independently of AI.

### SSH journal checks

Set `scan_ssh_journal` and `scan_host_journal` to false on hosts without systemd. Otherwise the service user needs permission to read the SSH service journal. Check visibility as that user with `journalctl -n 5 _COMM=sshd _COMM=sshd-session _COMM=sshd-auth`. Missing access may look like an empty journal. Avoid running AEGIS as root.

Each scan reads up to 5,000 recent SSH entries over the longer of 30 minutes and two scan intervals. It recognizes standard English OpenSSH password, public-key and keyboard-interactive PAM messages. It groups attempts by IP, ignores allowlisted sources and skips already stored journal cursors. High volume or long downtime can leave gaps. Monitor `aegis_journal_findings_total` and `aegis_journal_errors_total`.

### Model setup and spending limits

Choose a [provider profile](README.md#choose-a-model-provider) for a compatible hosted or local model. Start with a synthetic queue and confirm the host in **Ask AEGIS**. For a local model, check response time against the 30-second timeout before enabling automatic reviews. A slow model can still consume compute after the client disconnects.

Use a dedicated profile and a scoped key for each remote service. See [credential safety](SECURITY.md#model-credentials).

On startup and each scan, one worker checks recent pending events in descending risk order. Only `flagged` events at or above both 80 and the configured threshold qualify. Broader periodic pattern matches alone stay local. Offline, critical resource mode, disabled activation and shadow mode prevent live requests. Previously flagged events can qualify on restart.

The model receives a generic event category, severity, score, same-source event count and whether scenarios differ. IPs, raw messages, scenario strings and user names stay local. View `investigation.report` with `./scripts/run.sh show ID`. Validate the advice independently.

Routine chat defaults to six attempts per UTC day across the queue. Set `ai_activation.daily_request_limit` to adjust it. Automatic investigations and manual follow-ups on active high-risk events have no daily cap. The default eligibility window is one hour. Reviewed events lose the exemption. Provider billing and rate limits still apply. Restrict webhook access because forged alerts can generate costs.

The automatic worker records one reservation per attempt and observes a per-IP cooldown. The first critical escalation can pass an earlier noncritical cooldown. The global request interval still applies. A failed or interrupted request keeps its reservation and is never retried automatically. Three consecutive failures pause requests for 30 minutes. Changing queue files resets the history. Monitor `aegis_model_requests_total` and `aegis_model_errors_total`.

### Tuning automatic review

Watch `aegis_automatic_deferred_total` alongside `aegis_model_requests_total`. Frequent deferrals during bursts indicate that assessments are arriving faster than the worker can process them. Check whether repeated low-value scenarios need [manual review rules](README.md#handling-alert-bursts) before reducing the interval. Configure spending controls with the provider. Request spacing alone cannot bound the daily bill.

### Optional shadow simulation

Set `ai_activation.shadow_mode` to true to simulate a budget for a week. Use the README example, then send another high alert with the same IP and a different scenario. On a fresh queue the second event should say `would_activate`. Repeating it immediately should say `cooldown`. Use synthetic data in a separate test queue so it does not affect your operational estimates.

- Compare `aegis_ai_would_activate_total` with `aegis_escalations_total` over the same period. The latter counts all manual escalations. Inspect `below_threshold`, `cooldown`, `deferred` and `budget_exhausted` decisions for missed incidents before raising the threshold.
- Tune `minimum_risk_score`, `correlation_window` and `duplicate_cooldown` in the local JSON. The engine uses receipt time. Distinct scenario names from a shared IP can describe unrelated activity. Review sender mappings and NAT traffic before trusting the signal.
- Each simulated activation reserves the full `token_budget_per_incident`. The daily allowance resets at midnight UTC. Cooldowns and reservations survive restarts and manual review through the queue file. Switching to a fresh file resets this history. Metrics reset on restart.
- Set `ai_activation.enabled` to false to turn off scoring. Periodic local checks run independently. This also disables live inference.

## Measure before adding services

Track changes in queue size, memory pressure and delivery latency over a representative traffic window.

```bash
free -h
vmstat 1 5
ps -C aegis-soc -o pid,pcpu,rss,etime
du -h data/events.json
df -h data
curl -u viewer -fsS http://127.0.0.1:8088/metrics
```

- **Memory** — Compare available memory and process RSS (KiB). Check the later `vmstat` rows for sustained swap traffic in `si` and `so`. Existing swap usage alone cannot tell you whether the host is struggling now.
- **Disk** — Record queue size and free space daily. Each change writes a complete replacement while the old snapshot still exists. Reserve room for both files, growth and other host writes.
- **Load** — Add one component at a time. If sustained swapping or webhook latency rises, pause the latest addition and repeat the measurements.
- **Alert volume** — Compare increases in `aegis_alerts_total` and `aegis_escalations_total` over the same interval. Investigate noisy scenarios upstream. Allowlisting a source leaves its disk cost unchanged.

## Readiness failures

Poll [service health](README.md#service-health) from a separate local monitor. Treat timeouts and HTTP 503 as reasons to investigate. Avoid automatic restarts on storage warnings. A partial snapshot blocks startup. Enable `require_existing_state` after provisioning to cover loss of the entire volume.

- **Scan overdue** — Check the clock, process load, available storage and service logs. On startup allow the first scan to finish.
- **SSH collection failed** — Check journal access under the service account and look for storage errors. Verify a known event against the actual journal.
- **Queue or audit changed** — Keep CrowdSec enforcement running. Pause notification delivery if possible, stop AEGIS and preserve both the active and moved files. Check for log rotation, a restore, permission changes or another writer. Identify the authoritative snapshot and its matching audit history and credentials before restarting. Never clear the audit log to silence a warning.
- **Write failed** — Check free space, ownership and filesystem errors. A directory sync failure after replacement leaves the latest snapshot visible with uncertain durability. Writes stop. Check the disk and inspect the snapshot, reservations and external deliveries before restarting. After repair, verify successful delivery and readiness. Reconcile missed events with CrowdSec. AEGIS cannot guarantee that the sender will retry.

## Protect the queue

The service and each review command load the entire snapshot into memory. The list limit only controls output. Marking events reviewed does not reclaim space. There is no automatic expiration or deduplication. Repeated deliveries create separate records. A growing queue increases memory use and the cost of every write.

1. Before maintenance, pause notification delivery and account for alerts the sender may need to replay. Stop AEGIS. Leave CrowdSec enforcement running.
2. Copy the stopped queue, its `.host-state` baseline if enabled, its audit log and the associated private credentials to protected backup storage. Verify the copy with `cmp` and keep it under the same access controls as the original. Messages can contain sensitive log data.
3. To intentionally start a new queue, use a fresh path and provision it once with `require_existing_state` disabled. Re-enable the setting and update sender credentials. Verify a test alert before resuming delivery. Archived pending events remain in the old file and IDs can repeat across files.
4. To restore a snapshot, stop the service and point `queue_path` back to a verified copy. Preserve newer events separately. AEGIS does not merge snapshots.

If snapshot writes become a bottleneck, prioritize retention and a transactional store such as SQLite before adding more workers. Keep a single writer until the storage layer supports concurrency across processes.

## Troubleshooting

| Symptom | First check |
| --- | --- |
| Connection refused | Check the selected config, startup errors and port ownership with `ss -ltn`. |
| Port 9001 already in use | Set `crowdsec_webhook_addr` to an unused address such as `127.0.0.1:19001` in the local JSON, restart and update the sender URL to match. |
| HTTP 400 | Compare the body with the README example. Check for arrays, missing severity or an IP with a port. |
| HTTP 405 or 413 | Use POST and keep each body at or below 64 KiB. |
| HTTP 500 | Check directory permissions and disk space. Look for `aegis_queue_errors_total` on the metrics endpoint. |
| Empty metrics | Counters appear on first use and reset on restart. Send one valid test event. |
| Events stay pending | Use the [local review commands](README.md#review-alerts-locally). Local checks leave review status unchanged. |
