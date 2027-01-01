# ALYA security

**oh shit i pasted a key. i deleted the message tho. am i good?**

i'd rotate it now. you can figure out who saw it after the old one stops working

[which key did i leak](#which-key-did-i-leak) · [report a vulnerability](#report-a-vulnerability) · [first install or upgrade](#first-start-and-upgrades) · [model credentials](#model-credentials) · [missing files](#the-dashboard-is-empty-after-a-restart)

if you're here because the dashboard looks quiet, check [when the last scan finished](README.md#service-health) and whether ALYA could read the journal. those are two different questions

## which key did i leak

first figure out what the key could actually do. the file name matters here

| what got out | what it gives someone | what i'd do first |
| --- | --- | --- |
| `viewer` | read alerts, evidence, reports and metrics | replace the password and check which records were accessible |
| `operator` | viewer access plus chat and configured Vigil submissions | replace the password, check provider usage and look for unexpected cases |
| `webhook` | send alerts to the receiver if they can reach it | pause delivery, replace the token on both ends and check for alerts you didn't send |
| profile `key` | whatever the model provider granted that key | revoke it at the provider and check usage, charges and scope |
| Vigil token | the permissions granted by Vigil | revoke it in Vigil and check recent case activity and reader lists |
| `audit-key` | the ability to forge audit entries with access to the file | preserve the original files, isolate the affected system and compare against independent records |

**wait the webhook can cost me money too?**

yeah. it can't sign in to the dashboard. it can submit alerts. if those alerts qualify for live review, ALYA can spend money on them

if you need to pause inference, restart with `ALYA_PROVIDER_DIR=off`. check that setting in the environment of the service that actually runs ALYA. changing it in a random terminal won't change an already running process

revoking a provider key still matters. somebody with a copy can use it outside ALYA

### how do i replace a local password

1. stop ALYA. if you're changing the webhook token, pause the sender too
2. as the service account, replace **only** the affected `viewer`, `operator` or `webhook` file. use 32 fresh random bytes encoded as 64 hex characters. keep the file owner-only, mode `0600`. each credential needs its own value
3. update the affected client. think browser logins, a Prometheus password file or the protected CrowdSec notification config
4. restart ALYA. check that the new credential works and the old one fails. resume delivery and confirm a synthetic alert arrives once

**DON'T DELETE THE ACCESS DIRECTORY.** the audit key in there belongs to the existing audit history. swapping it out breaks verification. if the whole directory leaked, treat every credential in it as exposed

if the host itself was compromised, someone with the same access could read the replacement keys too. contain that first and use a trusted device for account recovery

## report a vulnerability

found something that lets a viewer send a chat request? or a case another user can read when they shouldn't?

please keep the details private

use **Security → Report a vulnerability** if GitHub offers it. otherwise contact the owner through a private channel you already have. if you need a way to reach the owner, ask for a private reporting channel without posting the details

here's enough to start a useful report

```text
i'm on version ___ on Linux
i signed in as ___ and used a synthetic alert
i expected ___ but got ___
i can reproduce it with these steps ___
this matters because ___
```

get the version with `./alya --version`. use a role like `viewer`, leave out your actual username. remove emails, real IPs, hostnames and any identifying details from screenshots too

don't attach a real queue, audit log, access directory, raw journal output or provider profile. if a credential got exposed, revoke it and check usage before sending the report

## first start and upgrades

### fresh install?

start with the [local demo](README.md#run-locally). you can test delivery and review without giving anything a model key

for the real service i'd do this in order

1. use Linux with Go 1.26.12 or a newer patched version. run ALYA under a dedicated unprivileged account on a trusted host
2. put the queue in a private directory. use numeric loopback addresses for both listeners. keep the config outside the data mount
3. keep model credentials out of JSON. set `ALYA_PROVIDER_DIR=off` and leave all three `ALYA_VIGIL_*` variables unset for the first local run
4. run `./scripts/build.sh` then `./scripts/run.sh`. both listeners need to bind before scanning starts. unknown config fields, unsupported resource modes and invalid allowlist entries stop startup
5. open [the dashboard](http://127.0.0.1:8088/). check the first scan, verify journal access if enabled and confirm a synthetic alert makes it through
6. now set `"require_existing_state": true` in the config the service really uses. restart with the same queue. check that the alert is still there

why wait until step 6? the first run needs to create the files. after that i want it to complain if the disk goes missing

### where’s my login

the first start creates four separate 256-bit credentials. they aren't printed to the terminal

with the default queue, look in `data/events.json.access/`. using a custom path? append `.access` to the complete queue filename

| file | use it for |
| --- | --- |
| `viewer` | everyday monitoring and metrics |
| `operator` | asking the model a question or sending a case to Vigil |
| `webhook` | authenticating the sender |
| `audit-key` | local integrity checks only. keep this one private |

the dashboard username is literally `viewer` or `operator`. read the matching file privately, e.g. `cat data/events.json.access/viewer` in a trusted terminal with recording off. keep passwords out of tickets, URLs, command arguments and chat

the console uses HTTP Basic over local HTTP. keep both listeners private. don't sync passwords to a shared browser. give Prometheus a protected password file and the `viewer` login

**does viewer access mean they can't change anything on the box?**

it limits what they can do over HTTP. the CLI uses filesystem permissions. someone who can write to the queue directory can get around dashboard roles. check who can access the files too

### upgrading an existing server?

**stop ALYA before copying anything.** back up the matching set together and protect it like a password

| default path | why you need it |
| --- | --- |
| `data/events.json` | the alerts, review decisions, reservations, chat count and case references |
| `data/events.json.audit` | the audit history |
| `data/events.json.access/` | all four files, including the key that verifies that history |

check ownership before changing permissions. the queue should be a regular file owned by the service account, mode `0600`. ALYA rejects symlinks, duplicate IDs and queue files readable by other users

older releases allowed unauthenticated delivery. an upgrade can't prove where an old alert came from or remove sensitive text that was already saved. check pending entries before enabling inference. the startup scan can assess them immediately

## the dashboard is empty after a restart

**was it empty before you restarted?**

if it wasn't, stop. don't start copying random files between backups

1. confirm the service loaded the right config. check its working directory too. a relative queue path can resolve somewhere else
2. check that the expected volume is actually mounted. an empty mount point can still be a perfectly valid directory
3. check for the queue, audit log and all four credential files. keep the current files intact while you investigate
4. if you need a restore, use a [matching backup taken while stopped](RECOMMENDATIONS.md#protect-the-queue). check the latest event and compare it with CrowdSec. reconcile missing deliveries and any linked Vigil cases before resuming live requests

since v0.8.0 a partial set stops startup. if **everything** disappears, the first-start default of `false` allows initialization. that's why the setting in step 6 lives outside the data mount

a complete older backup can still pass verification. check the timestamps against another source. an old snapshot can also roll back request counts and reservations

if a queue save fails after rename, the new file can already be visible. ALYA marks readiness unhealthy and refuses more writes. check the filesystem and reconcile recent reservations before restarting. don't resend a Vigil case until you check whether it already exists

one upgrade edge case. some older installs never wrote a queue if they never got an alert. only if you can independently confirm that installation was empty, stop it and have the service account create a new owner-only file containing `[]` at the missing queue path. never overwrite an existing snapshot. missing data alone is no proof the queue was empty

## host monitoring

even older configs now default to enabling three [local checks](docs/host-monitoring.md). grant only the access you intend. leave both journal switches off if broad journal access is inappropriate. don't change sudo policy or file permissions just to clear a warning

the [full installer](docs/sensors.md#install-the-stack) enables ALYA, Docker and both sensors at boot. it grants broad system journal read access. use `--core-only` to skip those sensor and access changes. verify your archive before running anything as root. keep offline kits private and build them from a clean release with the sample config

the [sensor helper](docs/sensors.md) runs separately as a Docker admin. keep the checkout and cache under trusted ownership. never give the ALYA service Docker access. Falco can observe host processes and Suricata can read traffic on the selected interface. restrict journal access and retention because original alerts can include addresses and other sensitive details. verify offline archives through a trusted channel before unpacking them

the first file sample is a baseline, even if somebody already changed a file. keep a trusted copy elsewhere. protect and back up `<queue_path>.host-state` with the queue. it contains fixed target names and fingerprints. it isn't authenticated by the audit chain. missing state on startup creates a new baseline even with `require_existing_state`. while running, losing the established file raises a readiness error

**wait does that mean my files end up in chat?**

nope. a host alert gets a fixed label, a summary and a count. for journal entries ALYA also saves a hash of the cursor so it can spot repeats. the actual file contents and raw host journal messages stay out of the alert

double check the original evidence tho. a process name or a log line can be misleading. host findings never get automatic model reviews or unlimited chat

## what can chat actually run

only the operator can post to `/api/assistant`. same origin, JSON and the same session headers as alert chat. each check writes a fixed audit label. keep the console on loopback

there's no interactive shell. ALYA runs `/usr/bin/systemctl is-active --quiet` for two fixed units, `crowdsec.service` and `clamav-daemon.service`. one second each, minimal environment, exit status only. messages and model replies never supply command arguments. don't give the service sudo

**Investigate with agent** is a separate operator action on the same endpoint. it streams local observations separately from the model answer. the model can select host categories and counts, collection status, pending counts, an hourly comparison, local monitoring status, service status or cached maintenance notices. there are no model-supplied arguments. the server checks the entire selection before running it. unknown and repeated checks stop the review

you've got 35 seconds and up to 3 routine model attempts per review. ALYA logs each tool choice and reserves and logs each attempt separately. hit stop halfway through? the provider might've already got the request

the provider gets your question, excerpts of up to two earlier successful agent exchanges in that thread and the results of selected checks. ALYA doesn't automatically attach IPs, raw alerts, journal lines, headlines or other threads. your own text and previous model replies can contain sensitive information. reload to clear the tab. treat model answers as advice and verify them against local observations

host explanations are opt-in per question. the provider gets your question, aggregate alert counts, host finding categories and coverage, monitoring warnings, service status and maintenance timestamps and counts. the latest queue entry stores the routine reservation. raw logs, alert IDs, headlines and earlier chats stay out of this prompt. keep secrets out of your question too

`threat_feed` defaults to false. when enabled in normal or economy mode the service reads [Microsoft Threat Intelligence](https://www.microsoft.com/en-us/security/blog/topic/threat-intelligence/feed/) over HTTPS every six hours and at startup. the feed client respects HTTPS_PROXY and NO_PROXY. use a trusted proxy if you configure one. no redirects or article downloads. the reader limits responses to 2 MiB and the dashboard escapes headlines. treat them as external text. a stale signature file or missing update notice needs follow-up

## model credentials

**what am i actually trusting when i pick a model?**

the server at the address you put in `base-url`. if it's a gateway, check who runs it, what it logs and where it forwards requests. HTTPS verifies the hostname. you still have to check that it's the one you meant to use

scheduled assessments and operator chat share one [provider profile](README.md#choose-a-model-provider). fresh installs have no provider selected. upgrading from an older config? check [provider migration](docs/provider-migration.md) before switching

- make a new directory outside Git for each destination. use `0700` for the directory and `0600` for its files. the service account owns them. protect the parent directories and launch environment too
- put `protocol`, `base-url` and `model` in separate files. a remote profile gets a dedicated, limited `key`. local profiles reject key files
- never change the host under an existing key. ALYA rejects symlinked profile files, mixed legacy environment settings and keys in the host JSON. the dashboard displays the host and model, so keep secrets out of both
- set a provider spending limit where available. [six routine requests](README.md#routine-and-high-risk-requests) doesn't cap live high-risk spending

remote profiles require HTTPS. the client ignores proxy environment variables, refuses redirects and limits response bodies to 256 KiB

**i'm using a local model tho**

check which process owns the loopback port. whoever runs that listener gets the summary and your questions. a local server can still forward them elsewhere

### i switched providers and chat says 409

**did i get the provider settings wrong?**

a 409 by itself doesn’t tell you that. reload the dashboard first. after a restart, ALYA refuses requests from an old tab so yesterday's chat doesn't accidentally go to today's provider

writing your own client? get `chat_session` from `GET /api/activity` and pass it in `X-Alya-Session` with each chat request. a stale session returns HTTP 409 before a reservation. you still need operator authentication

restart after rotating credentials. reload open tabs and check the host and model before sending anything

### what if the alert itself contains a key

ALYA withholds webhook text fields containing recognized credentials, private key headers, common secret assignments or URLs with embedded passwords. chat rejects recognized secrets. redaction can miss unfamiliar formats and encodings

keep raw logs out of chat. [automatic summaries](README.md#what-leaves-the-machine) omit raw messages. your question is text you're choosing to send

a reply is displayed as text. the model has no execution tools. firewall changes and host containment stay with a human using separate administrative tools

## CrowdSec notifications

stock CrowdSec can use a static header. put only the contents of the `webhook` file in the protected notification definition readable by CrowdSec. use `Authorization: "Bearer YOUR_WEBHOOK_TOKEN"`. keep that definition out of Git and turn off debug logging of headers

**i turned on signed delivery and now everything gets a 401**

does your sender actually sign each request? a static header can't do that. setting `"signed_webhook": true` disables bearer fallback

for a sender that supports signing, these details have to match exactly

| field | value |
| --- | --- |
| `X-Alya-Timestamp` | Unix time in seconds, written as ASCII |
| signed input | those timestamp bytes, a literal period, then the exact POST body bytes |
| key | text of the webhook file without the trailing newline |
| `X-Alya-Signature` | lowercase hex HMAC-SHA256 of that input |

even changing whitespace in JSON after signing changes the bytes. keep clocks synchronized. the receiver allows five minutes of skew and rejects repeated signatures while they’re cached. restarting clears the in-memory replay cache

at 10,000 live signatures a fresh valid signed request gets `503` until a slot expires. repeats and bad signatures still get `401`. expiry is checked on incoming valid signatures. let the cache drain and check sender volume before retrying. restarting just to clear it drops replay protection for previously accepted requests

## runtime storage checks

before replacing the queue or appending to the audit log, ALYA checks file identity, size, modification time, owner and permissions

leave both files out of automatic log rotation. if a check fails, look for a replaced file, changed permissions or a mount problem before restarting. check disk space separately

changes between checks or edits that preserve metadata can slip through. someone who controls the service account can also change its files. keep independent protected backups

## isolation and audit

using the [systemd unit](deploy/alya-soc.service)? it runs without Linux capabilities and has its own private state directory

- binary at `/usr/local/bin/alya`
- root-owned, service-readable config at `/etc/alya-soc/config.json`, with secrets kept out
- relative queue paths resolve under `/var/lib/alya-soc`
- the commented credential settings use systemd credentials. journal group membership gives broad access. if that's inappropriate, disable both journal readers

**the audit says a webhook authenticated. did the alert get saved?**

check the response and queue too. authentication happens before ALYA validates the alert. a valid sender can send malformed JSON

wanna know when something ran? check the owner-only `.audit` file. it logs starts, authenticated deliveries, chat and assessment requests and CLI reviews. each entry has a timestamp, a fixed action label and an event ID when there's one

ALYA verifies a keyed chain when opening the service or reviewing an alert. a failed check stops that operation. preserve the evidence and investigate before restoring a verified backup

the chain can't prove nobody removed the end of the file, restored a complete older copy or forged entries with the key. compare with independent records and monitor free space

## Vigil trust boundary

[setting up cases](README.md#send-an-alert-to-vigil)? the configured Vigil origin gets the Vigil bearer token. verify the hostname and protect the launch environment. keep it separate from the webhook token and model key. restart after rotation

HTTPS uses system certificate validation. plain HTTP is accepted only on numeric loopback on a trusted machine. redirects and environment proxies are disabled

the dashboard can show a viewer the case ID. Vigil decides who can read the case. check it with the intended reader **and** an unrelated account before relying on it

## change review

push a topic branch and open a pull request for `main` or `improve-ingestion`. check the diff and security results with the owner before merging. [CODEOWNERS](.github/CODEOWNERS) covers every path, including the workflows and itself

**can someone just skip the hook?** yes. hooks only run in clones where they're installed. keep write access limited to the owner until GitHub enforces review

where the plan allows it, require pull requests and code owner approval on both branches. dismiss stale approvals and block force pushes and deletion. a sole owner can't approve their own pull request. if needed, limit administrator bypass to changes going through a pull request

## source and dependency checks

install Gitleaks 8.30.1 on your PATH and configure your public author name and GitHub noreply email. from the repo root, use this if you're on the default hooks directory and have no existing hooks

```bash
for name in pre-commit pre-push; do
  hook=$(git rev-parse --git-path "hooks/$name")
  test ! -e "$hook" && install -m 755 "scripts/$name" "$hook"
done
```

already have hooks? review them and integrate the scripts manually. the push hook reads ref updates from standard input

the commit hook checks both email addresses and scans staged changes. the push hook checks outgoing commits and rejects direct pushes to `main` and `improve-ingestion` in that clone. still read your diff. a screenshot of your home network can pass a secret scanner just fine

to check reachable branch and tag history with redacted output

```bash
gitleaks git --redact=100 --config .gitleaks.toml --log-opts='HEAD --branches --tags --remotes=origin' .
```

## dependency checks

after an upgrade run `./scripts/check.sh` for formatting, `go vet ./...`, `go test -race` and a build. run `govulncheck ./...` for known Go vulnerabilities. Dependabot checks Go modules and GitHub Actions weekly. repository admins manage security alerts, push protection and branch rules separately

ALYA uses the Go standard library. CrowdSec and Vigil run separately and need their own updates. the reference revisions are CrowdSec `c3a73287ec372692d031e4f87176f9ccdb10ed1f` and Vigil `9148923fbed6232ee4f02cf0266e8a356ac3431d`

## integration coverage

a green build can't tell me whether your server is reading the right journal or whether the bouncer actually applied a decision

[here's what we tested](docs/verification.md), which accounts could see the case and what to repeat on your own deployment
