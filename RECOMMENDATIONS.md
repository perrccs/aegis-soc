# AEGIS setup and optimization

[Quick start](README.md) · [Sample JSON](configs/aegis.json) · [Hardware snapshot](SPECS.md)

## Start with one host

On the two-core Pentium G3260, start with the native Go binary and a local CrowdSec installation. Keep the bouncer running independently so stopping AEGIS for maintenance leaves enforcement in place. Verify the [sample alert](README.md#run-locally) before enabling real notifications.

The current Compose file references a missing Dockerfile. Use the build and run scripts for this revision. Run AEGIS as an unprivileged user with write access to the queue directory.

### Make local settings survive updates

Run these commands from the repository root. The copy step preserves an existing override.

```bash
test -e configs/aegis.local.json || cp configs/aegis.json configs/aegis.local.json
chmod 600 configs/aegis.local.json
```

Edit the local file, then restart with `./scripts/run.sh`. Git ignores this file. The script uses it in preference to the sample. An explicit `./scripts/run.sh --config /absolute/path/to/config.json` takes priority. The runner resolves relative queue paths from the repository root. The binary reads JSON only.

| Setting | Recommendation |
| --- | --- |
| `allowlist` | Review both sample IPs before deployment. Use individual IP addresses. CIDR ranges are unsupported. Matches still get recorded and affect only AEGIS routing. |
| `crowdsec_webhook_addr` | Keep `127.0.0.1:9001` for a local sender. A container has its own loopback unless it shares the host network. |
| `listen_addr` | Keep `127.0.0.1:8080` for local metrics. Use an authenticated proxy for remote access. |
| `queue_path` | Use a private local directory and one writer per file. Leave the adjacent `.lock` file in place. Linux releases the lock when the writer exits. Avoid shared storage. |
| `resource_mode` | Leave `normal` for the initial test. In `critical` and `offline` the scheduler records deferral for qualifying alerts. Events still accumulate. The current level 1 path behaves the same in `economy` and `normal`. |

Leave credentials unset during ingestion tests. Nonempty `NIM_API_KEY`, `NIM_MODEL` and `NIM_BASE_URL` environment values override JSON. They do not activate an investigation worker.

## Tune local checks

The default `scan_interval` is `15m`. The minimum is `1s` for testing. The lookback is one hour or one interval, whichever is longer. Watch `aegis_scans_total` for completed checks and `aegis_scan_findings_total` for findings. An unchanged finding stays quiet until restart. A new pending alert from that source can trigger another log entry.

Existing local JSON files override the sample. Set `ai_activation.shadow_mode` to false for immediate local flags. Verify with two high alerts from one source using different scenarios. The second should say `flagged` on a fresh queue. Neither mode sends data to a model.

### Optional shadow simulation

Set `ai_activation.shadow_mode` to true to simulate a budget for a week. Use the README example, then send another high alert with the same IP and a different scenario. On a fresh queue the second event should say `would_activate`. Repeating it immediately should say `cooldown`. Use synthetic data in a separate test queue so it does not affect your operational estimates.

- Compare `aegis_ai_would_activate_total` with `aegis_escalations_total` over the same period. The latter counts all manual escalations. Inspect `below_threshold`, `cooldown`, `deferred` and `budget_exhausted` decisions for missed incidents before raising the threshold.
- Tune `minimum_risk_score`, `correlation_window` and `duplicate_cooldown` in the local JSON. The engine uses receipt time. Distinct scenario names from a shared IP can describe unrelated activity. Review sender mappings and NAT traffic before trusting the signal.
- Each simulated activation reserves the full `token_budget_per_incident`. The daily allowance resets at midnight UTC. Cooldowns and reservations survive restarts and manual review through the queue file. Switching to a fresh file resets this history. Metrics reset on restart.
- Set `ai_activation.enabled` to false to turn off scoring. Periodic local checks run independently. Live inference is unavailable. A key alone never enables it.

## Measure before adding services

The reference host had 15 GiB RAM, around 5.9 GiB of swap in use and 22 GiB of disk available when measured. Check the current host before choosing a workload. The 30–100 MiB engine budget is a design target.

From the repository root, after the first accepted event, run these Linux checks at idle and again during a typical busy period.

```bash
free -h
vmstat 1 5
ps -C aegis-soc -o pid,pcpu,rss,etime
du -h data/events.json
df -h data
curl -fsS http://127.0.0.1:8080/metrics
```

- **Memory** — Compare available memory and process RSS (KiB). Check the later `vmstat` rows for sustained swap traffic in `si` and `so`. Existing swap usage alone cannot tell you whether the host is struggling now.
- **Disk** — Record queue size and free space daily. Each change writes a complete replacement while the old snapshot still exists. Reserve room for both files, growth and other host writes.
- **Load** — Add one component at a time. If sustained swapping or webhook latency rises, pause the latest addition and repeat the measurements. Defer a full Vigil deployment on this machine.
- **Alert volume** — Compare increases in `aegis_alerts_total` and `aegis_escalations_total` over the same interval. Investigate noisy scenarios upstream. Allowlisting a source leaves its disk cost unchanged.

## Protect the queue

The service and each review command load the entire snapshot into memory. The list limit only controls output. Marking events reviewed does not reclaim space. There is no automatic expiration or deduplication. Repeated deliveries create separate records. A growing queue increases memory use and the cost of every write.

1. Before maintenance, pause notification delivery and account for alerts the sender may need to replay. Stop AEGIS. Leave CrowdSec enforcement running.
2. Copy the stopped queue to private backup storage. Verify the copy with `cmp` and keep it under the same access controls as the original. Messages can contain sensitive log data.
3. To start a new queue, set `queue_path` to a fresh filename and restart. Verify a test alert before resuming delivery. Archived pending events remain in the old file and IDs can repeat across files.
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
