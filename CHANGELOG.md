# Changelog

## v0.17.0

- Full installs now monitor managed Falco and Suricata containers every minute. The local console, chat and readiness endpoint report failures and stale samples. [Setup and recovery](docs/sensors.md#managed-sensor-watchdog).

## v0.16.1

- Keep IP matches in sync with the loaded alerts. When matches disappear or checks are switched off, an active matches filter stays empty until you clear it.
- Report an unavailable configured IP list in readiness and recover on the next successful scan.
- Keep reopened chat timelines within one incident and match numeric `#ID` searches exactly.
- Keep unsent assessments eligible for retry when an audit write fails. Refuse to save an event ID that would prevent queue recovery.

## v0.16.0

- Group alerts by incident, show source-specific review steps and suggest a single priority alert for operator-confirmed Vigil handoff.
- Run local service checks for priority incidents and summarize the last scan in local chat with `check incidents`.
- Optionally recheck source IPs in the latest 5,000 alerts against a local indicator file. [Configuration and limits](README.md#check-old-alerts-against-a-new-ip-list).

## v0.15.0

- **Breaking change.** Standardize environment variables, HTTP headers, metrics, sensor containers, fleet inventory and storage keys on ALYA. Follow the [migration guide](docs/sensors.md#upgrading-to-v0150) before upgrading.
- Stop accepting previous service layouts and local override names automatically. The queue format is unchanged.

## v0.14.0

- Rename the executable to `alya`, the sample to `configs/alya.json`, the systemd unit to `alya-soc.service` and the fleet module to `alya_status.py`. Use ALYA for exports, offline kit filenames and console labels.
- Preserve the installed service layout on upgrades and support the old local config override. Update manual commands that use the previous executable name.

## v0.13.0

- Publish matching `alya-soc` ZIP and tar.gz downloads for Linux amd64 and arm64. Verify either format with the release's SHA256SUMS. The executable, service and configuration retain their existing names.
- Update the release workflow to recognize the renamed GitHub repository.

## v0.12.0

- Redesign the alert queue with filtered severity trends, pending and reviewed counts, and an expandable breakdown by origin and scenario.
- Add views for local host findings, CrowdSec alerts and linked Vigil cases. Keep investigations, exports and operator checks available on small screens.

## v0.11.0

- Include the administrator installer, Falco and Suricata setup, configuration and offline kit builder in both Linux release downloads. Full installation enables services at boot. Use `--core-only` to skip sensors and journal grants. ClamAV remains separate.
- Add fleet status, rolling updates and optional stock CrowdSec firewall bouncer deployment in the source tree. Include bouncer status in local service checks.

## v0.10.0

- Add Linux amd64 and arm64 release downloads, SHA-256 checksums and contribution templates.

- Allow a critical escalation through an earlier noncritical assessment cooldown on the same IP. Preserve repeat suppression and global pacing.
- Sync the queue directory after atomic replacement and stop writes if durability is uncertain.
- Return HTTP 503 for new valid signed deliveries when the replay cache is full. Check trusted journalctl locations for both journal readers.

- Add local host findings, file integrity baselines, TCP pressure counters, selected journal alerts and agent coverage summaries. All three default on for existing configurations too. Explicit false values are respected.
- Add a Docker helper for pinned Falco and Suricata images, rule validation, offline transfer and journal integration. ClamAV stays separate.

- Let operators run a bounded review with model-selected read-only checks, live observations, follow-up questions and cancellation. Each model call counts toward the routine allowance.

- Add operator chat for local monitoring, separate side questions, optional model explanations and opt-in Microsoft threat headlines.

- Start without a default provider and use one private profile for scheduled reviews and chat. Set `ALYA_PROVIDER_DIR=off` to disable inference.
- Support Responses, Azure v1 Chat Completions, Gemini generateContent and native Ollama alongside existing protocols.
- Add provider-neutral counters. See [migration notes](docs/provider-migration.md) for existing credentials and dashboards.

## v0.9.0

- Add separate profiles for OpenAI-compatible services, Anthropic Messages and keyless local servers. Existing provider settings continue to work.
- Show the destination host and model in chat. Exclude saved reports from prompts and reject stale chat sessions after restart. Reload the dashboard after upgrading. Custom chat clients need the [session header](SECURITY.md#model-credentials).
- Reject oversized provider replies and mixed provider settings. Keep the existing request metrics for all adapters.
- Document [provider setup](README.md#choose-a-model-provider), [credits](CREDITS.md) and [licensing](LICENSE).

## v0.8.0

- Persist an empty queue on first start. Refuse to restart with a partial set of queue, audit and credential files.
- Add `require_existing_state` to prevent initialization on an absent volume. Enable it after provisioning.
- Read the [migration instructions](SECURITY.md#first-start-and-upgrades) before upgrading an older installation.

## v0.7.0

- Added authenticated liveness and readiness endpoints and a dashboard warning for interrupted monitoring.
- Queue writes now check for unexpected changes before replacing a snapshot. Audit writes refuse a detached or changed log.
- Added a [recovery guide](RECOMMENDATIONS.md#readiness-failures). Stop ALYA before restoring or rotating its files.

## v0.6.0

- Local scans now continue during model requests. The console reports the last local scan independently of pending assessments.
- Automatic reservations are spaced ten seconds apart by default. The interval survives restarts using the same queue. High-risk incidents retain their daily exemption.
- Operators can exclude exact, noncritical CrowdSec scenarios from automatic assessment. The default exclusion list is empty.
- Credential filtering now covers common password and token assignments, private key headers and embedded URL passwords.

Existing configurations pick up the new defaults. See [alert bursts](README.md#handling-alert-bursts) and [verification scope](docs/verification.md).

## v0.5.2

- Both listeners must bind before scans start. Invalid configuration and unsafe queue files prevent startup.
- SSH coverage warnings now distinguish failed reads, unreadable entries and the journal entry limit.

## v0.5.1

- Moved the console to loopback port 8088 to avoid CrowdSec’s default local API port.
- Removed the private network address from the sample allowlist.

## v0.5.0

- Added operator-confirmed restricted Vigil cases and persistent protection against duplicate submissions.
