# changelog

## v0.17.1

- rewrote the docs, issue forms, console guide and chat messages. same commands and config. if you match CLI output in a script, check the new wording for pending and reviewed alerts

## v0.17.0

- did the sensors go quiet or did they die? full installs now check the managed Falco and Suricata containers every minute. the console, chat and readiness endpoint tell you if a sensor went down or the checks stopped. [setup and recovery](docs/sensors.md#managed-sensor-watchdog)

## v0.16.1

- fixed the IP filter. losing the last match used to bring back every alert in your export. now you get zero results until you clear the filter or another match shows up
- report an unavailable configured IP list in readiness and recover on the next successful scan
- reopening chat won't drag in a whole other incident just because the IP matched. searching for `#ID` with a number now finds that exact alert
- keep unsent assessments eligible for retry when an audit write fails. refuse to save an event ID that would prevent queue recovery

## v0.16.0

- group alerts by incident, show source-specific review steps and suggest a single priority alert for operator-confirmed Vigil handoff
- run local service checks for priority incidents and summarize the last scan in local chat with `check incidents`
- optionally recheck source IPs in the latest 5,000 alerts against a local indicator file. [configuration and limits](README.md#check-old-alerts-against-a-new-ip-list)

## v0.15.0

- **Breaking change.** standardize environment variables, HTTP headers, metrics, sensor containers, fleet inventory and storage keys on ALYA. follow the [migration guide](docs/sensors.md#upgrading-to-v0150) before upgrading
- stop accepting previous service layouts and local override names automatically. the queue format is unchanged

## v0.14.0

- rename the executable to `alya`, the sample to `configs/alya.json`, the systemd unit to `alya-soc.service` and the fleet module to `alya_status.py`. use ALYA for exports, offline kit filenames and console labels
- preserve the installed service layout on upgrades and support the old local config override. update manual commands that use the previous executable name

## v0.13.0

- publish matching `alya-soc` ZIP and tar.gz downloads for Linux amd64 and arm64. verify either format with the release's SHA256SUMS. the executable, service and configuration retain their existing names
- update the release workflow to recognize the renamed GitHub repository

## v0.12.0

- redesign the alert queue with filtered severity trends, pending and reviewed counts, and an expandable breakdown by origin and scenario
- add views for local host findings, CrowdSec alerts and linked Vigil cases. keep investigations, exports and operator checks available on small screens

## v0.11.0

- include the administrator installer, Falco and Suricata setup, configuration and offline kit builder in both Linux release downloads. full installation enables services at boot. use `--core-only` to skip sensors and journal grants. ClamAV remains separate
- add fleet status, rolling updates and optional stock CrowdSec firewall bouncer deployment in the source tree. include bouncer status in local service checks

## v0.10.0

- add Linux amd64 and arm64 release downloads, SHA-256 checksums and contribution templates

- allow a critical escalation through an earlier noncritical assessment cooldown on the same IP. preserve repeat suppression and global pacing
- sync the queue directory after atomic replacement and stop writes if durability is uncertain
- return HTTP 503 for new valid signed deliveries when the replay cache is full. check trusted journalctl locations for both journal readers

- add local host findings, file integrity baselines, TCP pressure counters, selected journal alerts and agent coverage summaries. all three default on for existing configurations too. explicit false values are respected
- add a Docker helper for pinned Falco and Suricata images, rule validation, offline transfer and journal integration. ClamAV stays separate

- let operators run a bounded review with model-selected read-only checks, live observations, follow-up questions and cancellation. each model call counts toward the routine allowance

- add operator chat for local monitoring, separate side questions, optional model explanations and opt-in Microsoft threat headlines

- start without a default provider and use one private profile for scheduled reviews and chat. set `ALYA_PROVIDER_DIR=off` to disable inference
- support Responses, Azure v1 Chat Completions, Gemini generateContent and native Ollama alongside existing protocols
- add provider-neutral counters. see [migration notes](docs/provider-migration.md) for existing credentials and dashboards

## v0.9.0

- add separate profiles for OpenAI-compatible services, Anthropic Messages and keyless local servers. existing provider settings continue to work
- show the destination host and model in chat. exclude saved reports from prompts and reject stale chat sessions after restart. reload the dashboard after upgrading. custom chat clients need the [session header](SECURITY.md#model-credentials)
- reject oversized provider replies and mixed provider settings. keep the existing request metrics for all adapters
- Document [provider setup](README.md#choose-a-model-provider), [credits](CREDITS.md) and [licensing](LICENSE).

## v0.8.0

- persist an empty queue on first start. refuse to restart with a partial set of queue, audit and credential files
- add `require_existing_state` to prevent initialization on an absent volume. enable it after provisioning
- read the [migration instructions](SECURITY.md#first-start-and-upgrades) before upgrading an older installation

## v0.7.0

- added authenticated liveness and readiness endpoints and a dashboard warning for interrupted monitoring
- queue writes now check for unexpected changes before replacing a snapshot. audit writes refuse a detached or changed log
- added a [recovery guide](RECOMMENDATIONS.md#readiness-failures). stop ALYA before restoring or rotating its files

## v0.6.0

- local scans now continue during model requests. the console reports the last local scan independently of pending assessments
- automatic reservations are spaced ten seconds apart by default. the interval survives restarts using the same queue. high-risk incidents retain their daily exemption
- operators can exclude exact, noncritical CrowdSec scenarios from automatic assessment. the default exclusion list is empty
- credential filtering now covers common password and token assignments, private key headers and embedded URL passwords

existing configurations pick up the new defaults. see [alert bursts](README.md#handling-alert-bursts) and [verification scope](docs/verification.md)

## v0.5.2

- both listeners must bind before scans start. invalid configuration and unsafe queue files prevent startup
- SSH coverage warnings now distinguish failed reads, unreadable entries and the journal entry limit

## v0.5.1

- moved the console to loopback port 8088 to avoid CrowdSec’s default local API port
- removed the private network address from the sample allowlist

## v0.5.0

- added operator-confirmed restricted Vigil cases and persistent protection against duplicate submissions
