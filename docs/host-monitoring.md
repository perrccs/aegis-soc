# Host monitoring on Linux

AEGIS collects evidence for review. CrowdSec decisions require a configured bouncer to block traffic. AEGIS never attaches an IP to a host finding or uses one to trigger a ban, terminate a process, delete files or start automatic model analysis.

## Enable the checks

All three checks default to enabled, including on upgrade. Explicit false settings are preserved. To override defaults, change the relevant fields in your active JSON object. The systemd example reads `/etc/aegis-soc/config.json`. The repository runner prefers `configs/aegis.local.json` when present.

```json
{
  "file_integrity": true,
  "scan_host_journal": true,
  "tcp_pressure": true
}
```

Restart the updated service. Open **Host monitoring** and check the status of each source. Use **Show host findings** to see individual records. The normal view groups host observations by category and network sources by IP. In chat, use **Send** with “check host” to see the latest local summary. **Investigate with agent** can select the host summary when you explicitly request a model review.

The first scan runs on startup. A 15 minute scan interval can miss short-lived changes. Keep independent real-time monitoring and notifications for time-sensitive incidents.

## What to verify

| Signal | Input | First response |
| --- | --- | --- |
| Account files, group membership, privilege policy | Changes to readable local files plus matching account utility logs | Compare with approved administrator changes and identity records. |
| SSH policy, cron, systemd, hosts and loader settings | Changes since the previous successful baseline | Compare with a trusted copy and the deployment log. Preserve evidence before restoring anything. |
| Privilege activity | Recognized sudo root commands and sudo or su denial messages | Confirm who initiated the session in the original log. Successful administration can be routine. |
| Access controls | Selected kernel AppArmor and SELinux denial messages | Check which workload and policy were involved. |
| Availability | Kernel OOM kills, connection tracking exhaustion and systemd crash reports | Check resource limits and service health. A crash alone cannot establish compromise. |
| Firewall | At least 20 kernel UFW block messages in one window | Inspect firewall logs and verify enforcement independently. |
| TCP pressure | Increase in Linux ListenDrops or SyncookiesSent counters | Compare traffic volume with backlog capacity. These counters can rise during legitimate load. |
| Malware | A compatible ClamAV detection message | Use the scanner report for the file, signature and disposition. |
| Processes and containers | Falco warnings or higher, in JSON | Read the original runtime rule and workload context. |
| Network IDS | Suricata EVE alert JSON | Verify the signature and flow in the IDS. |

## File integrity

The service fingerprints the following locations under `/etc` with SHA-256. It includes name, permissions, owner, group and regular file contents. For symbolic links it hashes the link destination string. Directories include immediate children and one additional level. Each top-level target has a limit of 1,024 entries and 8 MiB of file contents.

- `passwd`, `group`, `sudoers`, `sudoers.d`
- `ssh/sshd_config`, `ssh/sshd_config.d`
- `crontab`, `cron.d`, `cron.daily`, `systemd/system`
- `ld.so.preload`, `hosts`

Missing targets are tracked so later creation is visible. An unreadable or over-limit target retains its previous fingerprint. The dashboard lists the affected categories. Do not give AEGIS root access just to clear a warning. User home directories, arbitrary application files, file ACLs and extended attributes are outside this watch list.

The first readable sample establishes trust on first use. Verify the machine against known-good records first. AEGIS stores only fixed target names and digests or absence markers in `<queue_path>.host-state`. It advances the comparison after findings are saved. This lets you see later changes while the previous alert stays pending. The baseline cannot reconstruct files. A local attacker with write access to both state and system files can hide changes. Keep independent backups.

If the baseline disappears while the worker runs, inspection stops with a state error. If it is absent on startup a new baseline is created, even with `require_existing_state`. Restore it with the stopped queue to preserve comparisons. Do not delete a baseline to dismiss a finding.

## Journal and external tools

The reader uses a separate local journal query for up to 5,000 selected entries over the longer of 30 minutes and two scan intervals. Each category produces at most one finding per scan. A fingerprint of the final matching cursor suppresses replays across restarts. Window counts overlap. The timestamp on a finding is when AEGIS saved it. Consult the source journal for exact times.

Run the collector without root. Journal membership grants broad read access. Verify with the actual service account and enable it only when appropriate. The host and SSH readers have separate switches. An empty window can mean no activity or missing access. A partial result, entry cap or error can hide events. No individual source is guaranteed healthy by a successful query.

For third-party reports, first confirm the sensor works independently and sends output to the local systemd journal. The [sensor setup helper](sensors.md) can provision Falco and Suricata separately from the Go service. ClamAV requires its own installation. File-only logs, forwarded logs under other unit names, and differently formatted payloads may never match.

| Sensor | Expected journal source | Message format |
| --- | --- | --- |
| [ClamAV](https://docs.clamav.net/) | `clamav-daemon.service`, `clamav-clamonacc.service`, or process `clamscan`, `clamd`, `clamdscan` | Message ending in ` FOUND` |
| [Falco](https://falco.org/docs/) | `falco.service`, process `falco` or `CONTAINER_NAME=aegis-falco` | A JSON object with a nonempty `rule` and `priority` of Warning, Error, Critical, Alert or Emergency |
| [Suricata](https://docs.suricata.io/) | `suricata.service`, process `suricata` or `CONTAINER_NAME=aegis-suricata` | One JSON object with `event_type` equal to `alert` and nonempty `alert.signature` |

Only sensor names with matching reports in the latest window appear under **Host monitoring**. Local process names can be imitated. Treat matches as leads. AEGIS itself cannot identify every miner, ransomware infection or unauthorized outbound connection. Coverage depends on the sensors, their rules and the logs available to this service.

## Verification and notifications

1. Confirm **Files** transitions from baseline creation to comparison and **TCP** from baseline to comparison on the next scan. TCP counters are scoped to the service's network namespace and restart on process startup or counter reset.
2. Verify a known, authorized change during maintenance against its source record. For external sensors use their documented benign test events in an isolated environment. Confirm both the original sensor event and the AEGIS finding.
3. Use **Show host findings** and open a row. Verify the source, category and local review status. Confirm that no model attempt was made as a result of the finding.
4. Connect an authenticated Prometheus scraper and set up notifications for increases in `aegis_host_critical_total`, `aegis_host_findings_total` and `aegis_host_coverage_warnings_total`. These counters start on first use and reset on restart. Alert separately on failed scrapes and `/-/ready` errors. A dashboard alone will not page you.

For offline rule and baseline checks run `go test ./internal/host ./internal/scheduler` from the repository root.
