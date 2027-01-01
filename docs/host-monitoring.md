# host monitoring on Linux

a file changed at 2am. ok but who changed it?

idk yet. a host finding alone can't tell us that. ALYA won't pin it on an IP, ban anyone, kill a process, delete a file or ask a model about it automatically. for CrowdSec to actually block traffic you still need a configured bouncer

## enable the checks

all three checks are on by default, even after an upgrade. if you turned one off with `false`, it stays off. to override defaults, change the relevant fields in your active JSON object. the systemd example reads `/etc/alya-soc/config.json`. the repository runner prefers `configs/alya.local.json` when present

```json
{
  "file_integrity": true,
  "scan_host_journal": true,
  "tcp_pressure": true
}
```

restart the updated service. Open **Host monitoring** and check the status of each source. use **Show host findings** to see individual records. the normal view groups host observations by category and network sources by IP. in chat, use **Send** with “check host” to see the latest local summary. **Investigate with agent** can select the host summary when you explicitly request a model review

ALYA scans as soon as it starts. if a change happens and gets undone between two 15 minute checks, you might miss it. keep independent real-time monitoring and notifications for time-sensitive incidents

## what to verify

| signal | input | first response |
| --- | --- | --- |
| account files, group membership, privilege policy | changes to readable local files plus matching account utility logs | compare with approved administrator changes and identity records. |
| SSH policy, cron, systemd, hosts and loader settings | changes since the previous successful baseline | compare with a trusted copy and the deployment log. preserve evidence before restoring anything. |
| privilege activity | recognized sudo root commands and sudo or su denial messages | confirm who initiated the session in the original log. successful administration can be routine. |
| access controls | selected kernel AppArmor and SELinux denial messages | check which workload and policy were involved. |
| availability | kernel OOM kills, connection tracking exhaustion and systemd crash reports | check resource limits and service health. A crash alone can't establish compromise. |
| firewall | at least 20 kernel UFW block messages in one window | inspect firewall logs and verify enforcement independently. |
| TCP pressure | increase in Linux ListenDrops or SyncookiesSent counters | compare traffic volume with backlog capacity. these counters can rise during legitimate load. |
| malware | A compatible ClamAV detection message | use the scanner report for the file, signature and disposition. |
| processes and containers | Falco warnings or higher, in JSON | read the original runtime rule and workload context. |
| network IDS | Suricata EVE alert JSON | verify the signature and flow in the IDS. |

## file integrity

the service fingerprints the following locations under `/etc` with SHA-256. it includes name, permissions, owner, group and regular file contents. for symbolic links it hashes the link destination string. directories include immediate children and one additional level. each top-level target has a limit of 1,024 entries and 8 MiB of file contents

- `passwd`, `group`, `sudoers`, `sudoers.d`
- `ssh/sshd_config`, `ssh/sshd_config.d`
- `crontab`, `cron.d`, `cron.daily`, `systemd/system`
- `ld.so.preload`, `hosts`

missing targets are tracked so later creation is visible. an unreadable or over-limit target retains its previous fingerprint. the dashboard lists the affected categories. don't give ALYA root access just to clear a warning. user home directories, arbitrary application files, file ACLs and extended attributes are outside this watch list

ALYA trusts the first sample it can read. if something was already wrong, that could end up in your baseline too. compare the machine with a known-good record first. ALYA stores only fixed target names and digests or absence markers in `<queue_path>.host-state`. it advances the comparison after findings are saved. this lets you see later changes while the previous alert stays pending. the baseline can't reconstruct files. A local attacker with write access to both state and system files can hide changes. keep independent backups

if the baseline disappears while the worker runs, inspection stops with a state error. if it is absent on startup a new baseline is created, even with `require_existing_state`. restore it with the stopped queue to preserve comparisons. don't delete a baseline to dismiss a finding

## journal and external tools

the reader uses a separate local journal query for up to 5,000 selected entries over the longer of 30 minutes and two scan intervals. each category produces at most one finding per scan. A fingerprint of the final matching cursor suppresses replays across restarts. window counts overlap. the timestamp on a finding is when ALYA saved it. consult the source journal for exact times

run the collector without root. journal membership grants broad read access. verify with the actual service account and enable it only when appropriate. the host and SSH readers have separate switches. an empty window can mean no activity or missing access. A partial result, entry cap or error can hide events. no individual source is guaranteed healthy by a successful query

for third-party reports, first confirm the sensor works independently and sends output to the local systemd journal. the [sensor setup helper](sensors.md) can provision Falco and Suricata separately from the Go service. ClamAV requires its own installation. file-only logs, forwarded logs under other unit names, and differently formatted payloads may never match

| sensor | expected journal source | message format |
| --- | --- | --- |
| [ClamAV](https://docs.clamav.net/) | `clamav-daemon.service`, `clamav-clamonacc.service`, or process `clamscan`, `clamd`, `clamdscan` | message ending in ` FOUND` |
| [Falco](https://falco.org/docs/) | `falco.service`, process `falco` or `CONTAINER_NAME=alya-falco` | A JSON object with a nonempty `rule` and `priority` of warning, error, critical, alert or emergency |
| [Suricata](https://docs.suricata.io/) | `suricata.service`, process `suricata` or `CONTAINER_NAME=alya-suricata` | one JSON object with `event_type` equal to `alert` and nonempty `alert.signature` |

only sensor names with matching reports in the latest window appear under **Host monitoring**. local process names can be imitated. treat matches as leads. ALYA itself can't identify every miner, ransomware infection or unauthorized outbound connection. coverage depends on the sensors, their rules and the logs available to this service

## verification and notifications

1. confirm **Files** transitions from baseline creation to comparison and **TCP** from baseline to comparison on the next scan. TCP counters are scoped to the service's network namespace and restart on process startup or counter reset
2. verify a known, authorized change during maintenance against its source record. for external sensors use their documented benign test events in an isolated environment. confirm both the original sensor event and the ALYA finding
3. use **Show host findings** and open a row. verify the source, category and local review status. confirm that no model attempt was made as a result of the finding
4. connect an authenticated Prometheus scraper and set up notifications for increases in `alya_host_critical_total`, `alya_host_findings_total` and `alya_host_coverage_warnings_total`. these counters start on first use and reset on restart. alert separately on failed scrapes and `/-/ready` errors. A dashboard alone won't page you

for offline rule and baseline checks run `go test ./internal/host ./internal/scheduler` from the repo root
