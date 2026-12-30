# AEGIS security and migration

These settings apply to v0.9.0 on Linux. CrowdSec and Vigil stay separate. Do not share your model key with either service.

## Report a vulnerability

Keep security reports private. Use **Security → Report a vulnerability** if GitHub offers that option. Otherwise contact the repository owner through an existing private channel. If you have no private contact, request a reporting channel without describing the issue publicly.

Include the affected version, expected behavior, observed impact and a minimal example using synthetic alerts. Remove keys, email addresses, hostnames, real IPs and account names. Never attach a production queue, access directory or audit log. If a credential was exposed, revoke it immediately and review its usage before sharing a report.

## Change review

Push changes to a topic branch and open a pull request targeting `main` or `improve-ingestion`. Wait for the owner to review the diff and the security checks before merging. The [CODEOWNERS file](.github/CODEOWNERS) identifies the owner for every path, including workflows and the ownership file itself.

Keep write access limited to the owner until GitHub can enforce pull requests. On a plan that supports private repository rulesets, require pull requests, code owner approval and dismissal of stale approvals for both branches. Block force pushes and deletion. A sole owner cannot approve their own pull request. If needed, allow only the repository administrator to bypass reviews through a pull request.

## Source and dependency checks

Run `./scripts/check.sh` for formatting, vet, race tests and a build. Use `govulncheck ./...` to check known vulnerabilities. The weekly Dependabot configuration covers Go modules and GitHub Actions. Repository administrators manage security alerts, push protection and branch rules separately.

To scan staged changes and outgoing commits in a new clone, install Gitleaks 8.30.1 on your PATH and configure your GitHub noreply address and preferred public author name. From the repository root, run the following if you use the default hooks directory and have no existing hooks. If a hook is already installed, review it and integrate the corresponding script manually. The pre-push hook reads Git’s ref updates from standard input.

```bash
for name in pre-commit pre-push; do
  hook=$(git rev-parse --git-path "hooks/$name")
  test ! -e "$hook" && install -m 755 "scripts/$name" "$hook"
done
```

The commit hook requires GitHub noreply addresses and scans the staged diff. The push hook scans outgoing history on topic branches and rejects all direct pushes, including deletions, to `main` and `improve-ingestion`. These local hooks only run in clones where installed and can be bypassed. GitHub branch rules provide server-side enforcement. Review the diff yourself for infrastructure details and secrets that pattern matching can miss. To scan reachable branch and tag history with redacted output, run the following.

```bash
gitleaks git --redact=100 --config .gitleaks.toml --log-opts='HEAD --branches --tags --remotes=origin' .
```

## First start and upgrades

**Back up the complete state before upgrading.** For the default path, preserve `data/events.json`, `data/events.json.audit` and `data/events.json.access/` together. The directory must contain the operator, viewer, webhook and audit-key files. Stop AEGIS before copying. Protect backups as credentials.

Version 0.8.0 refuses partial state, including a queue copied without its matching audit log and credentials. Older installations that never received an event may have no queue. Only after independently confirming the installation was empty, stop the service and initialize a new owner-only JSON array at the missing path as the service account. Never replace an existing snapshot or assume a missing file was empty. For previously active installations restore the matching backup and reconcile alerts with CrowdSec.

After first start, set `require_existing_state` to `true` in the local configuration outside the data mount. If all files disappear, the default `false` allows a fresh installation. Neither mode detects a complete rollback to a valid older backup.

Before upgrading, check that the queue is a regular file owned by the service account with mode `0600`. Back up the queue and review ownership before changing permissions. AEGIS refuses queue symlinks, duplicate IDs and files readable by other users. Unknown configuration fields, unsupported resource modes and invalid allowlist entries also stop startup. Both loopback listeners must bind before scanning begins.

1. Use Go 1.26.12 or a newer patched version. Run AEGIS under a dedicated unprivileged account on a trusted host.
2. Remove nonempty `nim_api_key` values from JSON. Rotate any credential that was committed, logged or shared. Removing a file does not erase its history. For local-only operation leave `AEGIS_PROVIDER_DIR`, both NIM key variables and all three AEGIS_VIGIL_* variables unset.
3. Use numeric loopback listeners and a private queue directory. Stop older writers. Back up the old queue privately and inspect old pending records before enabling inference. Earlier versions allowed unauthenticated delivery, and this release does not retroactively authenticate old records or sanitize old files.
4. Run `./scripts/build.sh` then `./scripts/run.sh`. The first start creates independent random 256-bit credentials. No passwords are printed. The default directory is `data/events.json.access/`. A custom queue uses the same path with `.access` appended.
5. Open [the local dashboard](http://127.0.0.1:8088/). Use the username `viewer` for ordinary monitoring or `operator` for chat and configured Vigil submissions. Retrieve the matching password privately from the same-named file, for example `cat data/events.json.access/viewer` in a trusted, unrecorded terminal. Avoid pasting passwords into chat, URLs, shell command arguments or tickets.

| Credential file | Access |
| --- | --- |
| `viewer` | Dashboard, event evidence, reports and metrics |
| `operator` | Viewer privileges plus manual model requests and configured Vigil case creation |
| `webhook` | CrowdSec notification delivery only |
| `audit-key` | Local integrity checks only. Never distribute this key. |

HTTP Basic credentials travel over local HTTP. Keep both listeners private and avoid browser password syncing on shared systems. The CLI relies on operating system file permissions. A user with access to the queue directory can bypass HTTP roles. Configure existing Prometheus scrapers with Basic username `viewer` and a protected password file.

To rotate an access password, stop AEGIS and replace only that role's file with a new 32-byte random hex value using owner-only permissions. Restart and update the relevant client. Keep the audit key with its original audit history. Do not rotate it by deleting the access directory.

## Keep NVIDIA credentials outside the checkout

Use the following Bash block once in a private terminal. It creates a new file and refuses to replace an existing one.

```bash
(
  set -eu
  set +x
  umask 077
  mkdir -p "$HOME/.config/aegis"
  set -C
  read -rsp 'NVIDIA NIM key: ' secret
  printf '\n'
  test -n "$secret"
  printf '%s\n' "$secret" > "$HOME/.config/aegis/nim-key"
)
```

Start with `NIM_API_KEY_FILE="$HOME/.config/aegis/nim-key" ./scripts/run.sh`. The file must be a regular file owned by the service user with no group or other permissions. A direct `NIM_API_KEY` is still supported for compatibility. Never set both. An environment value may be observable by privileged processes and tooling. A credential file avoids putting the key into the startup environment.

The NVIDIA configuration accepts only `https://integrate.api.nvidia.com/v1`, uses standard TLS validation, ignores proxy environment variables and refuses redirects. Check your NVIDIA account for model access. The SSH reader runs the absolute system journal binary with a minimal environment. AEGIS cannot protect a credential from a compromised host, administrator or process with equivalent privileges.

## Other model providers

[Provider profiles](README.md#choose-a-model-provider) select a single destination at startup. The service rejects mixed NVIDIA environment settings, unsafe file permissions and symlinked profile files. Never reuse a directory to point an existing key at a different host. Protect the parent directories and the service environment from unauthorized changes. AEGIS cannot tell whether a custom hostname belongs to the provider you intended.

Remote profiles require HTTPS. The client ignores proxy environment variables, rejects redirects and limits response bodies to 256 KiB. Local profiles use numeric loopback addresses without credentials. Any process controlling the selected listener can receive questions and alert summaries. Check local port ownership before starting AEGIS.

Restart after rotating credentials. Reload open tabs before chatting. Dashboard clients must pass the current `chat_session` from `GET /api/activity` in `X-Aegis-Session` with each chat request. A stale session returns HTTP 409 before a reservation. This value prevents accidental conversation replay across restarts. Operator authentication is still required.

Use a provider-side spending limit where available. Keep credentials, raw logs and identifying data out of questions. Redaction cannot recognize every secret format.

## CrowdSec notifications

Stock CrowdSec can use a static header. Copy only the contents of the `webhook` file into a protected notification definition readable by CrowdSec. Use `Authorization: "Bearer YOUR_WEBHOOK_TOKEN"`. Keep this definition out of Git. Do not log headers at debug level. A working webhook can trigger paid assessments, so protect this token even when deliveries come from localhost.

For senders capable of signing requests, set `"signed_webhook": true` in the AEGIS JSON configuration. This disables the bearer fallback. Send the Unix timestamp in seconds in `X-Aegis-Timestamp` and the lowercase hex HMAC-SHA256 in `X-Aegis-Signature`. The input is the timestamp in ASCII, a literal period, then the exact POST body bytes. Use the webhook file's text without its trailing newline as the HMAC key. Keep clocks synchronized. AEGIS accepts five minutes of skew and rejects repeated signatures in the running process. The replay cache clears on restart. Static CrowdSec headers alone cannot produce dynamic signatures.

## Runtime storage checks

The running service checks file identity, size, modification time, ownership and permissions before queue replacement and audit append. Keep both files outside automatic log rotation. Use [stopped backups and restores](RECOMMENDATIONS.md#protect-the-queue). These metadata checks can miss changes between checks or edits that preserve metadata. They cannot guarantee disk capacity, detect an entirely missing state directory with first-start defaults or protect against a compromised service account.

## Isolation and audit

The optional [systemd unit](deploy/aegis-soc.service) runs without Linux capabilities and uses a private state directory. Install the binary at `/usr/local/bin/aegis-soc` and a root-owned, service-readable configuration without secrets at `/etc/aegis-soc/config.json`. Relative queue paths resolve under `/var/lib/aegis-soc`. The commented credential settings use systemd credentials. Journal group access is optional and broad. Disable the SSH reader when that access is inappropriate.

The owner-only `.audit` file beside the queue records service starts, authenticated deliveries, chat and assessment requests, and CLI review actions. Entries include timestamps, fixed action labels and event IDs where applicable. A keyed chain is verified when opening the service or reviewing an alert. An integrity failure stops that operation. Preserve evidence and investigate before restoring a verified backup. The chain cannot detect removal of a suffix, rollback of the entire file or forgery by someone holding the audit key. Store independent protected backups and monitor disk usage.

AEGIS withholds webhook text fields containing recognized keys, private key headers, common credential assignments or URLs with embedded passwords. Chat rejects recognized keys. These checks cannot identify every secret or encoding. Never intentionally submit secrets. Model context excludes raw alert messages. Model output is displayed as advisory text with no execution tools. No automated firewall or host containment action is enabled. Disruptive changes require a human using separate administrative tools.

## Dependency checks

AEGIS uses the Go standard library. It embeds no upstream source trees. The local upstream reference revisions are CrowdSec `c3a73287ec372692d031e4f87176f9ccdb10ed1f` and Vigil `9148923fbed6232ee4f02cf0266e8a356ac3431d`. Review those projects' own updates before deploying them.

Run `go test -race ./...`, `go vet ./...` and `govulncheck ./...` after each upgrade. A clean scan covers known advisories in the scanned Go code, not the safety of the entire deployment.

## Vigil trust boundary

Follow the [case setup](README.md#send-an-alert-to-vigil). The configured origin receives the Vigil bearer token. Protect the launch environment and verify the hostname. HTTPS uses system certificate validation. Plain HTTP is accepted only for numeric loopback addresses on a trusted machine. Redirects and environment proxies are disabled. Keep the token separate from the model key and the CrowdSec webhook credential. Restart after rotation. The local queue and dashboard expose linked case IDs to viewers. Vigil controls access to the case itself.

## Integration coverage

See [verification and rollout](docs/verification.md) for the tested versions, access checks, known limitations and steps to repeat on a deployment.
