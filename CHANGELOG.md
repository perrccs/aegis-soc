# Changelog

## v0.6.0

- Local scans now continue during NVIDIA requests. The console reports the last local scan independently of pending assessments.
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
