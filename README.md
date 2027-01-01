<p align="center">
  <img src="./docs/alya.webp" width="112" height="112" alt="Alya from Roshidere">
</p>

<h1 align="center">ALYA</h1>

<p align="center">
  <strong>Autonomous Log and sYstem Analyst</strong><br>
  <em>alya sometimes hides her feelings in syslog</em>
</p>

<p align="center">
  a self-hosted Linux security console for host changes, CrowdSec alerts and reports from Falco, Suricata and ClamAV. one local review queue, zero tokens for monitoring.
</p>

<p align="center">
  <a href="https://github.com/perrccs/alya-soc/releases"><img alt="Linux builds for amd64 and arm64" src="https://img.shields.io/badge/Linux-amd64%20%7C%20arm64-6750b9"></a>
  <a href="go.mod"><img alt="Go 1.26.12" src="https://img.shields.io/badge/Go-1.26.12-6750b9"></a>
  <a href="LICENSE"><img alt="MIT code license" src="https://img.shields.io/badge/license-MIT-6750b9"></a>
</p>

<p align="center">
  <a href="#run-locally">quick start</a> ·
  <a href="#just-give-me-the-download">downloads</a> ·
  <a href="#install-on-a-server">install guide</a> ·
  <a href="#security-console">screenshots</a> ·
  <a href="#data-flow">how it works</a> ·
  <a href="#configure-a-real-host">configuration</a> ·
  <a href="SECURITY.md">security</a> ·
  <a href="#qa">Q&amp;A</a>
</p>

one weird connection and suddenly i've got 6 tabs open trying to figure out what the hell happened at 2am. the container logs are in one place, the firewall decision is somewhere else and i'm scrolling through half an hour of journal entries looking for the same timestamp

so here's the idea. let the sensors do their jobs. keep the evidence on the box. give me a timeline i can actually read and let me decide which bits need a closer look. if the server has a quiet night i want to wake up to zero model requests

you can start with just the Go binary and a browser. wanna ask about an alert or get an automatic second opinion on high-risk stuff? add a model. need private cases? hook up Vigil. for blocking you'll want CrowdSec and a bouncer

> [!IMPORTANT]
> ALYA is still experimental. pls check all 3 before you trust it on a real server. did the sensor see it? did the alert reach ALYA? did the firewall actually block it? keep the console and webhook on loopback.

![dark console with severity trends and synthetic alerts grouped by incident](./docs/alerts-dark.png)

[open the dark screenshot](./docs/alerts-dark.png) · [open the light screenshot](./docs/alerts-explorer.png) · [mobile view](./docs/alerts-mobile.png) · [follow the screenshots](#security-console)

[walkthrough](#a-night-on-one-server) · [data flow](#data-flow) · [scoring](#how-scoring-works) · [host checks](#host-monitoring) · [CrowdSec](#connect-crowdsec) · [SSH](#read-the-ssh-journal) · [console](#security-console) · [chat](#ask-alya) · [Vigil](#send-an-alert-to-vigil) · [providers](#choose-a-model-provider) · [operations](#service-health)

## a night on one server

say we run a small web app. the app lives in a container, backups run from cron and somebody on the team just shipped a change to the backup schedule. i'm expecting a little noise tonight

at 02:15 i open ALYA and see **scheduled task changed**, a **runtime warning** and a **network signature alert**. all three say 02:15. that looks like one hell of a coincidence until you look at the scan time

here's a made-up incident. the times in the left column come from the deployment history and the original sensor records. the dashboard gives me a place to start looking

| time in UTC | evidence | what i'd check next |
| --- | --- | --- |
| 02:00 | the last file check finished | keep the previous known-good cron config handy |
| 02:03 | the deployment log shows a change under `/etc/cron.d` | compare the installed schedule, owner and command with the approved change |
| 02:06 | Falco recorded a warning in a container | read the rule and identify the workload and process that triggered it |
| 02:08 | Suricata recorded an alert on an outbound connection | check the signature, destination and flow in the original EVE record |
| 02:15 | ALYA compared the files and read the journal | open **Host findings** and match each category to the source records |

the cron edit happened at 02:03 according to the deploy log. the file check only tells me something changed between scans. if the backup runs at 03:00, a schedule change alone doesn't explain a connection at 02:08

in this example the cron file matches the approved change exactly. the Falco event came from the deploy container and the release log shows the same process running a migration. cool. two things i can explain

the network alert is still sitting there tho. rn all i've got is the host IP and several containers share it. i need the flow details and workload logs to work out which one made the connection. if those records are gone, “idk which container made the connection” is a perfectly useful thing to put in the notes. saves the next person from chasing a guess

> cron diff matches the approved backup change. Falco warning matches the migration in the deploy log. outbound flow at 02:08 still unexplained. saved the EVE record and deployment timestamps. next step is to identify the workload using that connection

i'd leave the network finding pending and put those notes in [Vigil](#send-an-alert-to-vigil) if the team uses it. even critical host findings stay in local review. this whole walkthrough costs zero tokens

## data flow

the Go process runs two local HTTP listeners, a scheduled scanner and a worker for automatic assessments. the dashboard reads the saved queue through the console listener. a second process can use the CLI to inspect the latest snapshot while the service is running

traffic takes two different paths into that queue. CrowdSec can deliver a notification as soon as a profile matches. file, TCP and journal checks run at startup and every 15 minutes by default. a sensor can raise an alert immediately and ALYA can still take a few minutes to show it

```mermaid
flowchart TD
    C[CrowdSec Security Engine] --> H[HTTP notification]
    C --> B[CrowdSec decisions and bouncer]
    H --> V[ALYA webhook validation]
    D[Host files, journal and TCP counters] -->|Local review| Q
    J[Local SSH journal] --> S[Scheduled SSH check]
    V --> P[Allowlist and local scoring]
    S --> P
    P --> Q[(JSON event queue)]
    Q --> T[Periodic review]
    Q --> R[Dashboard]
    Q --> CLI[Review CLI]
    T --> L[Local findings and metrics]
    T --> G{Eligible and outside cooldown?}
    G -->|Yes, with provider| N[Configured model]
    G -->|No| R
    N -->|Advisory report| Q
    R -. Operator confirms .-> F[Vigil restricted case]
```

CrowdSec and Vigil stay stock. ALYA owns the receiver, local checks, scoring, queue, console and model request policy. each external service keeps its own configuration, credentials and storage

CrowdSec makes its own decisions. a bouncer applies them to traffic. stopping ALYA leaves that path independent, though you can miss notifications while the receiver is down. check the sender's delivery behavior before planning downtime

the dashboard is custom. we took ideas from [CrowdSec’s Alerts Explorer](https://docs.crowdsec.net/) and [Vigil’s findings workflow](https://github.com/Vigil-SOC/vigil). the binary includes the UI, so there's no separate dashboard service, JS build step, remote fonts or external analytics

### coverage by source

| activity | where to start |
| --- | --- |
| changed accounts, sudo rules, scheduled jobs or systemd files | [built-in file checks](docs/host-monitoring.md) |
| privilege changes, denied access, process crashes or suspicious SSH logins | [local journal checks](docs/host-monitoring.md#journal-and-external-tools) |
| connection pressure and dropped connections | [TCP counters](docs/host-monitoring.md) |
| unusual process or container activity | [Falco](docs/sensors.md) |
| network signatures or malware detections | [Suricata and optional ClamAV](docs/sensors.md) |
| repeated abuse against a web app, proxy or another service | [CrowdSec](#connect-crowdsec) with the right log sources and collections |
| which servers are healthy and which have firewall rules loaded | [fleet checks and enforcement](docs/fleet.md) |

each machine has its own queue and credentials. the [fleet tools](docs/fleet.md) can check several servers, roll out updates and help verify the stock firewall bouncer. opening the dashboard on one server shows that server's queue

a webhook response of `202` means the event was saved. a single alert can be `flagged` by the scoring rules, have a `complete` model assessment and still be `pending` until [a person reviews it](#review-alerts-locally)

## how scoring works

the first decision is whether an event needs a human review. the second is whether an IP-based event has enough evidence for a local flag. a flag makes it a candidate for the model worker. you can use the first two decisions for triage without configuring a model at all

| input | stored outcome | review queue |
| --- | --- | --- |
| allowlisted webhook source | level 0, `recorded` | no |
| `info` or `low` webhook | level 0, `recorded` | no |
| `medium`, `high` or `critical` webhook from another IP | level 1, `pending` | yes |
| allowlisted SSH source | skipped by the journal reader | no |
| matching SSH pattern from another IP | level 1, `pending` | yes |
| host or sensor finding | level 1, `pending`, `local_review` | yes, without an automatic model request |

the sample only allowlists `127.0.0.1`. check your own overrides. ALYA compares individual IPs and normalizes IPv4-mapped IPv6 addresses. CIDR ranges won't work here. changing this list won't change CrowdSec's decisions

### correlation and cooldowns

| default | purpose | behavior |
| --- | --- | --- |
| 10 minutes | correlation | compare different scenario labels from the same IP when a new event arrives. |
| 15 minutes | scheduled scan | run enabled host and SSH checks, group pending IP events, then consider eligible events for assessment. the first check runs at startup. |
| 1 hour | cooldown | suppress repeat flags and independently limit live investigations for the same IP. |

medium starts at **40**, high at **60** and critical at **90**

take two different scenarios from the same IP inside the correlation window. if either is high or critical, the new event gets 80. if the new one is critical it gets 100

the label has to change. edits to the message or capitalization alone don't count. this is why a stable scenario name matters. giving every delivery a unique name makes repeats look like different evidence

the default flag threshold is 80. a high alert followed by a different high scenario can cross it. a repeat from that source can still score 80 while the flag is on cooldown

there's one important exception. say the worker reserved a high-risk assessment at 09:00 and two seconds later the same IP goes critical. that first critical escalation can get a fresh flag and its own assessment. the worker still waits for the global request interval (10 seconds by default) and checks eligibility again. another critical alert from that IP stays on cooldown. a failed attempt still counts

### patterns across a scan

the scanner groups pending CrowdSec and SSH events by IP. host events stay separate. it looks back one hour or one scan interval, whichever is longer. any one of these is enough for a finding

- at least one critical alert.
- a high alert and at least two distinct scenarios.
- at least three events covering two or more scenarios.

take three medium alerts across two scenarios over 45 minutes. i'd wanna see those together. i wouldn't wanna spend tokens on them just because there were three

the scan points out the pattern. each alert keeps its original score

you'll see this distinction in the lab. the scanner logs the latest event ID for the group, while the flag stays on the particular event that crossed the threshold

### what gets checked while you're away

say CrowdSec flags an IP at 02:01 and SSH logs a sign-in from it at 02:07. open **Alerts** and you'll see one incident. if the same IP comes back hours later it gets a new row. the gap between consecutive alerts is what matters here, 10 minutes by default (`ai_activation.correlation_window`). host findings group by rule because idk who caused a file change just from the time it happened

the console builds these groups from the latest 5,000 alerts before applying filters. open a row for the source checks, pending count and timeline. use **Group by origin** if you wanna see the same IP across different incidents. exporting a filtered view includes only the selected rows. incident IDs can change as older alerts leave the snapshot

every scan, even with the browser closed, alya picks one pending priority alert per incident for review. critical, flagged or on your local IP list qualifies. an existing or reserved Vigil handoff in the group suppresses the suggestion. when there's a suggestion, alya checks the local CrowdSec, bouncer and ClamAV service states once for the whole batch. ask `check incidents` in local chat for the last scan. an active service alone doesn't prove a block worked

**you approve the handoff.** if Vigil is configured, an operator can open the suggested alert and confirm a restricted case. only the selected alert's ID, time, score and priority go with it. these checks use zero tokens and leave the existing AI, firewall and review policies alone

#### check old alerts against a new IP list

add `"indicator_file": "/etc/alya-soc/indicators.txt"` to your local JSON config and restart once. use a regular file readable by the service, one exact IPv4 or IPv6 address per line. blank lines and lines starting with `#` are fine. keep it under 1 MiB, avoid symlinks and don't grant group or public write access

replace the file atomically whenever your trusted list changes. the next scan rechecks source IPs in the latest 5,000 alerts, including reviewed ones. **Show matches** opens the results across all time in that snapshot. an empty, malformed or unreadable list shows as unavailable and clears previous matches. removing an entry removes its match on the next scan

you supply the list. alya doesn't fetch one or turn news headlines into indicators. same IP could just mean a shared VPN, so check the original logs before escalating

## just give me the download

grab one `alya-soc` archive and `SHA256SUMS` from [releases](https://github.com/perrccs/alya-soc/releases). both formats contain the same Linux files. the executable is now `alya`. update any scripts that launch the extracted binary directly

run `uname -m` to check your machine. pick `amd64` for `x86_64` or `arm64` for `aarch64`. in a fresh directory with only your chosen download and its checksum file, run **one** of these examples. swap in the exact filename you downloaded

**ZIP**

```bash
sha256sum --ignore-missing -c SHA256SUMS &&
unzip alya-soc-v0.17.0-linux-amd64.zip &&
./alya --version
```

**tar.gz**

```bash
sha256sum --ignore-missing -c SHA256SUMS &&
tar -xzf alya-soc-v0.17.0-linux-amd64.tar.gz &&
./alya --version
```

check that your archive says `OK`. if your ZIP app stripped Linux permissions, run `chmod +x alya scripts/install scripts/sensors scripts/offline-kit` after verification. for a temporary trial, run the following as a regular user in the extracted directory

```bash
ALYA_PROVIDER_DIR=off ./alya --config configs/alya.json
```

open [the console](http://127.0.0.1:8088/) on that machine and use the operator password in `data/events.json.access/operator`. the sample enables local checks, so this trial can record real host findings. the lab below disables those readers

keep the same working directory across restarts. before upgrading, back up your state and extract into a fresh directory so you don't overwrite your config. read the [upgrade instructions](SECURITY.md#first-start-and-upgrades) and [provider migration notes](docs/provider-migration.md). older downloads may lack security fixes

the examples using `./scripts/run.sh` in this guide assume a Git checkout. the release archive ships the binary and installer. run `./alya --config /absolute/path/to/config.json` from the correct working directory for the equivalent manual launch

## run locally

two terminals. four fake alerts. one flag. zero model calls

this lab uses a fresh queue and example IPs. host and SSH checks, Vigil and model calls are off. you don't need CrowdSec installed

you need Linux, Bash, Git, Go 1.26.12 or newer and curl

### 1. build it

```bash
git clone https://github.com/perrccs/alya-soc.git
cd alya-soc
go version
./scripts/build.sh
```

if you already cloned it, just run the build script from the repo. it writes `./alya`

### 2. start ALYA in terminal A

run this from the repo root. keep the path it prints, you'll need it in terminal B

the temporary directory sticks around after Ctrl+C so you can check the results

```bash
lab=$(mktemp -d)
printf 'Lab directory for terminal B: %s\n' "$lab"
cat > "$lab/config.json" <<EOF
{
  "listen_addr": "127.0.0.1:18080",
  "crowdsec_webhook_addr": "127.0.0.1:19001",
  "queue_path": "$lab/events.json",
  "scan_interval": "10s",
  "file_integrity": false,
  "tcp_pressure": false,
  "scan_host_journal": false,
  "scan_ssh_journal": false
}
EOF
unset ALYA_VIGIL_URL ALYA_VIGIL_TOKEN_FILE ALYA_VIGIL_READER
ALYA_PROVIDER_DIR=off ./scripts/run.sh --config "$lab/config.json"
```

passwords for this run live in `$lab/events.json.access/`. use the file matching your browser login, `viewer` or `operator`

the lab uses `18080` and `19001`. the real defaults are `8088` and `9001`. if you change a port in the temporary config, change it in the commands too

### 3. send four alerts from terminal B

open terminal B in the same repo. paste the directory from terminal A when it asks. send all four within ten minutes

```bash
read -r -p 'Lab directory from terminal A: ' lab
for scenario in login-anomaly login-anomaly session-change session-change
do
  printf 'Authorization: Bearer %s\n' "$(<"$lab/events.json.access/webhook")" | curl -H @- -sS -o /dev/null -w '%{http_code}\n' \
    -H 'Content-Type: application/json' \
    -d "{\"source_ip\":\"192.0.2.10\",\"severity\":\"high\",\"scenario\":\"$scenario\"}" \
    http://127.0.0.1:19001/webhooks/crowdsec
done
./scripts/run.sh --config "$lab/config.json" pending
```

four `202` responses mean all four made it into the queue

now look at the last two rows

| ID | scenario | risk | decision | why |
| --- | --- | ---: | --- | --- |
| 0 | login-anomaly | 60 | `below_threshold` | one high alert |
| 1 | login-anomaly | 60 | `below_threshold` | a repeated label adds no evidence |
| 2 | session-change | 80 | `flagged` | a second scenario appears for the same IP |
| 3 | session-change | 80 | `cooldown` | the evidence remains visible while repeat escalation is suppressed |

ID 2 is where the scenario changed. by ID 3 the same IP was already on cooldown. you still get the evidence and the score. you don't get another flag for the same burst

### 4. check the numbers

```bash
./scripts/run.sh --config "$lab/config.json" show 2
printf 'user = "viewer:%s"\n' "$(<"$lab/events.json.access/viewer")" | curl -K - -fsS http://127.0.0.1:18080/metrics | grep '^alya_'
```

look for `alya_alerts_total 4`, `alya_escalations_total 4` and `alya_ai_flagged_total 1`

give it ten seconds for the next scan and run the metrics command again. you should see a scan finding too. the model request counter shouldn't even exist in this fresh process

### 5. mark one reviewed and see what changed

stop terminal A with Ctrl+C. back in terminal B we're only marking ID 2 reviewed. double check you're using the lab config here

```bash
./scripts/run.sh --config "$lab/config.json" review 2
./scripts/run.sh --config "$lab/config.json" pending
./scripts/run.sh --config "$lab/config.json" show 2
```

you should have three pending rows left. ID 2 is still there. it just says `reviewed` now

restart with the same file and the review sticks. the in-memory counters start over

[optional delivery test](docs/reference.md#delivery-lab) · try three requests to see how one can pass authentication and still get rejected

when you're done, keep the test credentials private and clean up that specific temporary directory

## install on a server

**upgrading from v0.14.0 or earlier?** [read the migration steps first](docs/sensors.md#upgrading-to-v0150). v0.15.0 uses `ALYA_*` settings, `X-Alya-*` headers and `alya_*` metrics. update senders, dashboards, sensor containers and service overrides together. back up the queue and credentials before switching

start with a verified Linux release from v0.11.0 or later. the installer starts services immediately. stop any temporary trial using the same ports, check the [system requirements and privileges](docs/sensors.md#install-the-stack) and back up existing state before upgrading

### full install

use this on a supported systemd host with journald, Python 3.9+ at `/usr/bin/python3`, a running rootful Docker Engine managed by systemd and a modern eBPF-capable kernel with BTF. run it from a trusted directory other users can't modify

```bash
sudo ./scripts/install
sudo systemctl status alya-soc.service --no-pager
sudo /opt/alya-sensors/scripts/sensors status
```

the installer enables ALYA and Docker at boot and starts Falco and Suricata with Docker's unless-stopped policy. Falco gets access to host processes. Suricata watches the sole IPv4 default interface unless you choose one with `--interface eno1` on the first install. only monitor traffic you're authorized to inspect

ALYA gets broad journal read access. the Go service doesn't need the Docker socket. the installer leaves CrowdSec, the firewall bouncer, Vigil, provider credentials and ClamAV to you

**is it quiet or did a sensor die?** the full install checks the managed Falco and Suricata containers every minute. open **Host monitoring** or click **Check sensors** in chat. no tokens. if either stops or the watchdog goes stale, readiness returns 503. a running container can still miss events, so [check delivery and troubleshoot the watchdog](docs/sensors.md#managed-sensor-watchdog). upgrading from an older version? rerun the full installer to enable it

first setup downloads the pinned images and rules. restarts and upgrades with the same pins reuse them. for several machines of the same architecture, [prepare one offline kit](docs/sensors.md#one-download-for-several-servers). keep the kit private and review the [redistribution terms](THIRD-PARTY-LICENSES.md#sensor-images-and-rules)

### core install

for machines without Docker or with sensors already running, use this **instead of the full install**

```bash
sudo ./scripts/install --core-only
```

this skips sensor setup and new journal grants. existing containers and permissions stay in place. [check your journal settings](docs/sensors.md#use-existing-services) and make sure the service account can actually read the sources you expect

### first start and persistence

the installed service uses `/etc/alya-soc/config.json`. the default operator password is in `/var/lib/alya-soc/data/events.json.access/operator`. open [the local console](http://127.0.0.1:8088/), check the first scan and [verify a known alert](docs/verification.md). check each sensor independently. a running container can be watching the wrong interface

on a fresh install leave `require_existing_state` at `false` for the first start. once you've verified the queue, credentials and audit log, set `"require_existing_state": true` in the persistent config and restart the service. keep the config outside the data volume

if the disk with your queue disappears you want ALYA to stop. an empty dashboard looks a little too reassuring when the whole point is to find out if something went wrong. back up the file baseline too. a missing `.host-state` file can produce a new baseline on startup even with this setting enabled

[verify sensor delivery](docs/sensors.md#verify-delivery) · [add ClamAV](docs/sensors.md#add-clamav-separately) · [update rules](docs/sensors.md#updates-and-removal) · [manage several servers](docs/fleet.md)

## configure a real host

for a systemd install, edit the file selected by the service unit. for a source checkout, leave the sample in Git and put your own settings in the ignored local file. this keeps an existing copy intact

```bash
test -e configs/alya.local.json || cp configs/alya.json configs/alya.local.json
chmod 600 configs/alya.local.json
```

an explicit `--config` wins. otherwise the repository runner looks for `configs/alya.local.json` first and uses [the sample](configs/alya.json) if that file is missing

it loads one file over the built-in defaults. it doesn't merge the two JSON files. the model and key live in a separate profile

[settings and defaults](docs/reference.md#settings) · restart after edits. relative paths start at the repo root with the runner. if you're starting the binary directly, set the working directory or use absolute paths

## host monitoring

open [**Host monitoring → Show host findings**](#reading-the-queue) to see individual records. for the cron example, look for `scheduled-tasks`. the first readable scan establishes the comparison point. compare that starting state to a trusted copy before relying on future changes

file checks, host journal checks and TCP pressure default to enabled, including on upgrade. an explicit `false` for `file_integrity`, `scan_host_journal` or `tcp_pressure` turns that check off. restart ALYA after editing and verify the baseline and journal access

the baseline stores fingerprints. it can't restore a file or show you the old contents. keep a separate trusted copy of important configs. a change that happens and gets reverted between samples can escape the comparison entirely

external reports need to reach the local systemd journal in a [recognized format](docs/host-monitoring.md#journal-and-external-tools). a Suricata alert written only to a file can be sitting right there on disk while the console stays empty. verify one original report in the journal and look for the corresponding category after the next scheduled scan

## connect CrowdSec

send **one JSON object per POST** to `http://127.0.0.1:9001/webhooks/crowdsec`. keep it at or below 64 KiB

one object. even an array with one alert in it will get a `400`. yep, those two damn brackets matter

```json
{
  "scenario": "example-authentication-alert",
  "source_ip": "192.0.2.10",
  "severity": "medium",
  "message": "Optional local context"
}
```

| field | contract |
| --- | --- |
| `scenario` | required nonempty string. use a stable label rather than a unique ID per delivery. |
| `source_ip` | required plain IPv4 or IPv6 address. omit ports, zone suffixes and CIDR masks. |
| `severity` | required. accepts `info`, `low`, `medium`, `high` and `critical`. case and surrounding whitespace are normalized. |
| `message` | optional string. saved locally as `payload`. avoid secrets. |
| `timestamp` | an optional string is accepted. ALYA uses its own receipt time for correlation. |

### notification format

CrowdSec's [HTTP example](https://github.com/crowdsecurity/crowdsec/blob/c3a73287ec372692d031e4f87176f9ccdb10ed1f/cmd/notification-http/http.yaml) sends a list. `[{...}]` still has brackets around it even when there's only one alert. [try both shapes in the lab](docs/reference.md#delivery-lab)

this example is for a **same-host, IP-only test profile**. leave `group_threshold` at one. the [CrowdSec broker](https://github.com/crowdsecurity/crowdsec/blob/c3a73287ec372692d031e4f87176f9ccdb10ed1f/pkg/csplugin/broker.go) uses that value to split deliveries into groups

```yaml
type: http
name: alya_local
log_level: info
group_threshold: 1
format: |
  {{- range . -}}
  {"scenario":{{ .Scenario | toJson }},"source_ip":{{ .Source.IP | toJson }},"severity":"medium"}
  {{- end -}}
url: http://127.0.0.1:9001/webhooks/crowdsec
method: POST
headers:
  Authorization: "Bearer YOUR_WEBHOOK_TOKEN"
  Content-Type: application/json
```

1. add this to CrowdSec's HTTP notifications. keep the ones you already have
2. add `alya_local` to the profile you want. limit it to alerts with a source IP and scenario
3. look at the rendered body. check the new row in `pending` and the webhook counter
4. decide how real scenarios map to severity before you let them trigger paid requests. **the example sends everything as medium**

check [CrowdSec's docs](https://docs.crowdsec.net/docs/notification_plugins/intro/) for the right paths and profile settings on your install

in a container, `127.0.0.1` usually points back into that container. check which network namespace each process uses before changing listeners

> [!WARNING]
> put the separate webhook token in CrowdSec's protected config. **never put your model key here**. both ALYA listeners require numeric loopback addresses. [signed delivery](SECURITY.md#crowdsec-notifications) needs a sender that can sign each request

## read the SSH journal

verify the reader separately from the timer. check the journal directly if the read failed, entries were unreadable or you hit the entry limit

run this as the account that runs ALYA. your own account might have access the service doesn't. these are the three process names the default reader checks

```bash
journalctl --no-pager -n 5 _COMM=sshd _COMM=sshd-session _COMM=sshd-auth
```

keep that output on the host. it can include usernames and network details. check the service account's journal permissions and the process names if known logins are missing

the reader recognizes standard English OpenSSH failures and successes for password, public-key and keyboard-interactive PAM authentication. it reads up to 5,000 recent entries over 30 minutes or two scan intervals, whichever is longer. it stores the journal cursor of the last piece of evidence to avoid saving the same burst twice

long outages, heavy traffic, localized messages or a different logging format can leave gaps. on hosts without a readable systemd journal, set both `scan_ssh_journal` and `scan_host_journal` to `false`. the CrowdSec receiver and pending checks still run

### a login across two scans

five failures from one IP followed by a successful login at 09:07 can produce one critical event at risk 90 when the reader runs at 09:15. if the previous scan already saved the failures, check for a separate success row

the IP might be a shared VPN. check the usernames in the original journal and confirm the session with the account owner. if they say “i haven't logged in today”, that's your “oh shit” moment. keep the alert pending, preserve the logs and follow your incident response process

## security console

open [the dashboard on 8088](http://127.0.0.1:8088/) locally or use [18080](http://127.0.0.1:18080/) for the lab. the first start creates separate credentials under `<queue_path>.access/`. read the matching file privately. use **viewer** for read access or **operator** to chat and open cases. metrics need a login too. keep the console off public proxies. see [roles and password rotation](SECURITY.md)

### reading the queue

the screenshots follow one demo session with synthetic alerts and a simulated local model. the actual console reads up to 5,000 recent events and refreshes every 30 seconds while visible with the detail panel closed. pick **Dark**, **Light** or **System** beside search. on mobile tap the half-filled circle. your browser remembers the choice when local storage is available

- **Alerts** starts with the last 24 hours. hit `/` and type an IP, a finding or an id like `#251`. on mobile swipe the navigation row sideways for more views
- **Breakdown** shows which origins and scenarios made up that spike. click a legend entry for an exact match, then switch to **Individual alerts** to see the order things happened in
- **Filters** lets you narrow it down by status, severity, source and decision. switching views clears those filters and your search but keeps the time window
- **Host findings**, **CrowdSec** and **SSH Journal** each show one source. expand **Host monitoring** to check what the last scan actually read. **Metrics** opens the Prometheus endpoint
- **Investigations** includes failed attempts. **Vigil cases** only shows alerts with a case reference in this queue
- **Export** gives you filtered JSON summaries. local messages, journal cursors and report text stay out. **source IPs are still in the export**

for the cron example, open **Host findings** and expand **Host monitoring**. the status line shows which checks ran. these demo rows were loaded into the queue with the readers off

![Host findings with simulated runtime, network and configuration alerts](./docs/host-monitoring.png)

## ask ALYA

sign in as an operator and hit **Ask Alya** beside refresh. you can use the local checks with an empty queue and no provider. start in main chat with this

> check whats happening

that runs a local check. zero tokens. you get the last hour of pending level 1 alerts, which one scored highest, when the SSH reader last ran and whether systemd sees CrowdSec, its firewall bouncer and ClamAV running. service results can be up to 15 seconds old

**unknown** means ALYA couldn't verify the result. the service check can tell you a bouncer is running. verifying a particular decision still takes a look at the actual firewall

![main chat recommends reviewing alert 251 after checking recent activity without a model](./docs/operator-chat.png)

[open the main chat screenshot](./docs/operator-chat.png)

- **side question** keeps a separate draft and transcript. switch back to main and your half-written question is still there
- **security updates** reads the last maintenance snapshot. ALYA checks the existing Ubuntu update notice, reboot marker and ClamAV daily file timestamp at startup and every six hours. other distros may show unknown. it doesn't install patches or scan files
- **threat news** shows up to three dated Microsoft Threat Intelligence headlines. set `"threat_feed": true` in your config and restart to opt in. someone writing about malware doesn't mean it's on your server

tick **Ask model to explain this snapshot** to send your question and a fresh summary to the configured provider. previous messages stay out of it. this always uses the routine allowance when sent, even if there's a critical alert. with an empty queue there's nowhere to save a reservation yet so you still get the local results

### from a group to one event

each group shows the highest severity and risk alongside the latest time and finding. a critical event at 09:03 and a medium event at 09:07 from the same IP can produce a single critical row stamped 09:07. one pending record keeps the group pending

main chat picked #251 as the highest scoring pending alert in the last hour. close chat, go to **Alerts**, search for `#251` and open the row. check the local evidence and timeline before reading the saved assessment

![ALYA evidence, assessment and timeline panel](./docs/investigation.png)

[open the investigation screenshot](./docs/investigation.png)

### alert chat

stay on #251 and switch from **Overview** to the chat tab. you can jump back to that conversation from main chat. “check what's happening” still runs the local host check

**Overview** has the local rule and saved report. the console checks progress every four seconds so you might miss a quick step. the status bar shows the last scan, matching source groups and how many routine requests you have left

**use a test queue the first time.** the service scans on startup. if you give it a real queue full of eligible alerts it can start making requests immediately

![alert 251 follow-up questions about the SSH journal and a shared VPN](./docs/alert-chat.png)

[open the chat screenshot](./docs/alert-chat.png) · this example uses a simulated local model. saved reports stay out of the prompt

alert chat sends your question, parts of up to two previous model exchanges and a summary of the alert. ALYA leaves out the raw payload and source IP. anything you type yourself goes with your question. **DON’T PASTE SECRETS INTO CHAT**

reload and the chat clears from browser memory. the daily count stays in the queue. you can see what the worker did and read the model's explanation. replies are advice. private reasoning traces aren't displayed

### agent review

personally idc how detailed a report is if it just repeats the alert. try asking for a comparison

switch back to **main chat** or **side question**, type your question and click **Investigate with agent**. Enter uses **Send**. leave the model checkbox unchecked for a local snapshot

> check what's happening and compare it to the previous hour

![agent review with three local observations and a separate model answer](./docs/agent-review.png)

[open the agent screenshot](./docs/agent-review.png) · simulated provider and synthetic alerts

the model chooses from six read-only checks. it can summarize host findings and coverage, look at pending alerts, compare two hours of pending counts, check monitoring and SSH collection, read service status or check cached maintenance notices. the counts exclude reviewed alerts. it can’t type commands into a shell, create VMs, probe for vulnerabilities, scan files or change firewall rules

you can ask a follow-up. the provider gets this question, the selected results and excerpts from up to two earlier successful agent exchanges in the same thread. **side question** keeps its own context. reload to clear both

a completed review takes **two or three routine requests**. you need a saved alert, a configured model that follows JSON instructions and at least two routine requests left. if the model asks for an unknown check or repeats one, ALYA stops. you can also hit **Stop review**. requests already reserved still count

## send an alert to Vigil

you can skip Vigil for now. i'd get one fake alert into the dashboard before messing with cases. [first start and upgrades](SECURITY.md#first-start-and-upgrades) covers the local setup

use a trusted Vigil install with restricted cases enabled. demo mode refuses them. check your version against the [Vigil API we tested](https://github.com/Vigil-SOC/vigil/blob/9148923fbed6232ee4f02cf0266e8a356ac3431d/core/api/v1/cases_router.py)

you need two things from Vigil

- a dedicated token with `cases.read` and `cases.write`
- the intended reader’s **principal ID**. the account submitting the case can lose access as soon as it's created

store the token outside the repo. the ALYA service user should own the file with mode `0600`. stop the old process first. set all three variables where you launch ALYA and replace the example origin and reader

```bash
export ALYA_VIGIL_URL=https://vigil.example.org
export ALYA_VIGIL_TOKEN_FILE="$HOME/.config/alya/vigil.token"
export ALYA_VIGIL_READER=person-id-from-vigil
./scripts/run.sh
```

sign in as **operator** and open a pending test alert. hit **Create restricted Vigil case**. cancel it once and verify no case appeared

now confirm it. check the case ID in Vigil as the intended reader. try an unrelated account too. that account shouldn't see it. a dashboard viewer can't submit cases

on confirmation ALYA sends one `POST /api/v1/cases` with the alert number, UTC receipt time, risk score, priority, reader ID and fixed case text. zero model calls

the finding list is empty on purpose. alert 42 in ALYA and finding 42 in Vigil could be completely unrelated. the IP, raw messages, chat and model report stay out of that request

ALYA remembers the case ID. comments and status changes stay in Vigil

if the result says **unconfirmed**, check Vigil as the intended reader before doing anything else. [recovery steps](#vigil-and-recovery)

## review alerts locally

use the same `--config` as the running service for every command. otherwise you can end up looking at a completely different queue

| command | what it does | concurrent with service |
| --- | --- | --- |
| `./scripts/run.sh pending` | show up to 20 pending alerts, oldest first | yes |
| `./scripts/run.sh pending 50` | adjust the display limit from 1 to 1,000 | yes |
| `./scripts/run.sh show 2` | print the complete event, including any assessment | yes |
| `./scripts/run.sh review 2` | mark a pending event reviewed and update its timestamp | stop the writer first |

you can read the latest saved snapshot while ALYA runs. marking an alert reviewed writes to it

the service keeps its own copy in memory and holds an exclusive writer lock in a sibling `.lock` file. if another process edited the snapshot, the service could overwrite that change on its next save

pause upstream notifications where possible. stop ALYA, review the right IDs, restart it and check delivery. leave the lock file alone. Linux releases the lock when the writer exits

reviewing a row keeps the history. it won't free up disk space

## when the model gets a request

getting a webhook doesn't start a model call. ALYA saves the event and replies to the sender

the scheduled check decides what qualifies for automatic review. in main chat, **Send** runs the local check unless you ask for a model explanation. **Investigate with agent** starts a separate model review

### choose a mode

| goal | configuration | result |
| --- | --- | --- |
| run locally | `ALYA_PROVIDER_DIR=off` | local scores, flags and scheduled checks |
| estimate demand | `ai_activation.shadow_mode` set to `true` | simulated reservations and `would_activate` decisions |
| request assessments | provider configured, activation enabled, shadow off and `normal` or `economy` resource mode | eligible pending events can reach the configured endpoint |
| pause model traffic | `resource_mode` set to `offline` or `critical` | keep local collection and scans running |

shadow mode is optional. it simulates an arrival decision. a live scan checks again later, so pending status, cooldown and eligibility might have changed by then

### handling alert bursts

the scanner runs separately from the model worker. SSH reads and local correlation can keep going during a slow request. check the last local scan time on the dashboard even while the model is busy

high-risk pending events go first. the worker reserves one automatic assessment at a time. by default there's at least ten seconds between reservations, even after restarting with the same queue

**automatic assessment queued** means it'll look again after the delay. a higher score can move ahead. if an alert gets too old for automatic review, you can still look at it locally

to keep a noisy noncritical CrowdSec scenario out of automatic review, put its exact name in `ai_activation.manual_only_scenarios`. the default list is empty. try `["lab/notification"]` for a scenario with that name. matching ignores case

you still see the evidence and you can still ask about it. it can also help another event reach the threshold. critical alerts and SSH findings keep their normal rules

### automatic assessment sequence

1. take the highest risk recent pending alerts first. handle one request at a time
2. check that the event is `flagged`, came from CrowdSec or the SSH reader and still passes the current allowlist
3. check **both** the configured threshold and the hard floor of 80. setting the local threshold to 60 won't send a 60 to the model
4. skip manual-only scenarios. check for an earlier attempt, the per-IP cooldown and the minimum interval across sources
5. save the reservation **before** sending the summary. skip the request if the write fails
6. save a successful reply under `investigation.report`. the event stays pending until a person reviews it

### routine and high-risk requests

| request | ALYA daily limit |
| --- | --- |
| routine chat across the entire queue | six attempts, reset at midnight UTC |
| Investigate with agent | two or three routine attempts per completed review, even during a high-risk incident |
| chat about a qualifying high-risk event | uncapped while eligible |
| automatic high-risk assessments | uncapped across incidents, one attempt per event with a per-IP cooldown |

the high-risk exception follows the selected alert. it has to be a recent pending, flagged level 1 event from CrowdSec or the SSH journal. the score must reach both 80 and the configured threshold. the source still has to pass policy and the event must fall inside the scan window, normally the last hour

mark it reviewed and the exception ends. other alerts still have their own eligibility checks

routine attempts count even if the provider errors out. restarting with the same queue keeps the count. upgrading from the old token accounting to v0.3.0 starts a fresh counter

the client asks for at most 512 output tokens per request. shadow mode has its own token budget

**there's no daily spending cap for live high-risk requests in ALYA.** only give trusted users and senders access to the dashboard and webhook. set a spending limit with your provider if they offer one

a failed or interrupted attempt keeps its reservation. ALYA won't automatically retry the same event. three consecutive client failures pause requests for 30 minutes

that pause lives in memory. reservations live in the queue and survive a restart. switching files or restoring an older snapshot can lose that history

## what leaves the machine

with Vigil settings and model credentials unset and no profile selected, ALYA processes alerts locally. CrowdSec handles its own upstream connections

the optional threat feed makes an HTTPS request to Microsoft at startup and every six hours in normal or economy mode. Microsoft sees the connection IP. the feed respects `HTTPS_PROXY` and `NO_PROXY`. no alerts or chat go with it. it’s off by default

turning off inference **doesn't disable Vigil**. an operator can still send a [restricted case](#send-an-alert-to-vigil) if it's configured

here's roughly what the model gets for the SSH example. the automatic summary uses a fixed set of fields

> SSH authentication failures followed by successful authentication. severity critical. risk 90/100. one pending event from this source. multiple scenarios false.

| included in the assessment prompt | retained locally or omitted from the prompt |
| --- | --- |
| generic event category | raw webhook messages and SSH journal lines |
| severity and risk | source IPs and hostnames |
| count of pending events from this IP | usernames and exact scenario labels |
| whether scenarios differ | queue file, local event IDs and journal cursors |

the endpoint gets the model name and normal connection metadata. a remote service also gets its dedicated credential. keep it in a private file outside Git and shell history

the report is text for a human reviewer. ALYA can't run commands from the report, change your firewall or forward that report to Vigil. check the full local record before sharing it. there's usually more in there than the model saw

## choose a model provider

choose by API format. one profile per process handles both chat and automatic reviews. the sample starts with no model, endpoint or key

| API format | `protocol` | example `base-url` | authentication |
| --- | --- | --- | --- |
| Chat Completions | `openai` | `https://api.openai.com/v1` | Bearer token |
| OpenRouter | `openai` | `https://openrouter.ai/api/v1` | Bearer token |
| Groq | `openai` | `https://api.groq.com/openai/v1` | Bearer token |
| Responses | `responses` | `https://api.openai.com/v1` | Bearer token |
| Azure OpenAI v1 Chat Completions | `azure` | `https://RESOURCE.openai.azure.com/openai/v1` | `api-key` |
| Anthropic Messages | `anthropic` | `https://api.anthropic.com/v1` | `x-api-key` |
| Gemini generateContent | `gemini` | `https://generativelanguage.googleapis.com/v1beta` | `x-goog-api-key` |
| local Chat Completions | `local` | `http://127.0.0.1:1234/v1` | none |
| native Ollama | `ollama` | `http://127.0.0.1:11434/api` | none |

use the base URL in the table. ALYA adds `/chat/completions`, `/responses`, `/messages`, `/models/{model}:generateContent` or `/chat` for you

for Gemini give it the bare model ID without `models/`. on Azure use your resource hostname and the deployment name

check the endpoint and model capabilities together. ALYA needs system instructions, non-streaming text and support for the output limit. Chat Completions sends `max_tokens`. for a different payload, signed auth or a required query string, use a trusted gateway that speaks one of the supported formats. ALYA won't silently send the same alert to another provider if the first one fails

[credential safety](SECURITY.md#model-credentials) · [migrating existing installations](docs/provider-migration.md)

### create a remote profile

do the [local lab](#run-locally) first. look through pending alerts before connecting a real queue. the startup scan can make requests right away

run this in Bash as the service user after building ALYA. use a fresh directory for every destination. verify the hostname **before** you enter the key

```bash
(
  set -euo pipefail
  set +x
  umask 077
  root="$HOME/.config/alya/providers"
  mkdir -p "$root"
  dir="$root/openai"
  mkdir "$dir"
  printf '%s\n' openai > "$dir/protocol"
  printf '%s\n' https://api.openai.com/v1 > "$dir/base-url"
  read -rp 'Model ID: ' model
  printf '%s\n' "$model" > "$dir/model"
  read -rsp 'Provider key: ' secret
  printf '\n'
  printf '%s\n' "$secret" > "$dir/key"
  unset secret
  ALYA_PROVIDER_DIR="$dir" ./scripts/run.sh
)
```

when switching services, change the directory name, protocol and base URL together. use an absolute path outside the checkout. the service account owns the directory (`0700`) and all four files (`0600`)

the server at that address gets the key. HTTPS checks the connection to that hostname. you still need to trust whoever runs it

### use a local model

start your model server on the same host. here's the one-time setup for Ollama on its default port

```bash
(
  set -eu
  umask 077
  dir="$HOME/.config/alya/providers/ollama"
  mkdir -p "$(dirname "$dir")"
  mkdir "$dir"
  printf '%s\n' ollama > "$dir/protocol"
  printf '%s\n' http://127.0.0.1:11434/api > "$dir/base-url"
  read -rp 'Installed model ID: ' model
  printf '%s\n' "$model" > "$dir/model"
)
```

keyless profiles need a numeric loopback address. leave the `key` file out entirely. check where the local server sends requests too. ALYA can't control what that server does next

### restart or switch

```bash
ALYA_PROVIDER_DIR="$HOME/.config/alya/providers/ollama" ./scripts/run.sh
```

replace `ollama` with your profile name. in a service manager use the full absolute directory path

reload the dashboard after restarting and verify the host and model shown in main chat before sending a question. a tab from before the restart can't send your old conversation

saved reports stay available locally and out of chat prompts. switching profiles keeps the queue's routine count and previous reservations

restart with `ALYA_PROVIDER_DIR=off` to turn off the provider. local scans keep running. you can also pause requests with `offline` resource mode while keeping the profile loaded

## service health

start with the time of the last completed scan. a dashboard can load even when the reader is having trouble

check both endpoints with a viewer account on the console listener. these commands prompt for the password so it stays out of shell history

```bash
curl -u viewer --max-time 5 --fail-with-body http://127.0.0.1:8088/-/healthy
curl -u viewer --max-time 5 --fail-with-body http://127.0.0.1:8088/-/ready
```

| check | expected response | what to do if it fails |
| --- | --- | --- |
| `/-/healthy` | HTTP 200 and `ok` | check the process, listener and credentials. |
| `/-/ready` | HTTP 200 with `ready` true, an empty `problems` array and optional `sensors` status | read the HTTP 503 response and follow the [recovery guide](RECOMMENDATIONS.md#readiness-failures). |
| either endpoint without credentials | HTTP 401 | use a local viewer credential. |

how late is too late? ALYA gives a local scan two intervals or 30 seconds, whichever's longer. it checks for journal errors, an unavailable configured IP list, unexpected queue or audit changes and unresolved write failures too

empty reads and hitting the journal entry limit are separate coverage warnings. the readiness check doesn't write files, send a test alert, call your provider or check the firewall

i'd still want to see one known alert travel all the way from the sender to the dashboard. then i'd verify the decision on the CrowdSec side

check [service metrics](docs/reference.md#service-metrics) for delivery errors and model requests. counters reset on restart. the queue keeps growing even after review, so [plan for storage](docs/reference.md#capacity-planning) and [back up the state](RECOMMENDATIONS.md#protect-the-queue) before upgrades

## testing and contributing

start with the [verification record](docs/verification.md) for the checks already run and the ones that depend on your own deployment

to run the checks yourself, use Linux with Go and a C compiler for the race detector. the [live worker tests](internal/scheduler/live_test.go) use synthetic authentication messages and an in-process HTTP server. no paid credentials needed

```bash
./scripts/check.sh
```

[follow an alert through the code](docs/reference.md#source-map)

### license and distribution

the README portrait is a fan adaptation of Alya from *Alya Sometimes Hides Her Feelings in Russian*. the MIT license covers the original ALYA code and excludes the character artwork. keep the [copyright and license](LICENSE) with it. run `./scripts/package.sh` on Linux to package a binary. the archive in `dist/` includes the Go license and the [third-party notices](THIRD-PARTY-LICENSES.md)

CrowdSec and Vigil run separately. the offline sensor cache has its own rules for redistribution. keep it out of public releases

[downloads](https://github.com/perrccs/alya-soc/releases) · [contributing](CONTRIBUTING.md) · [release notes](CHANGELOG.md) · [security and upgrades](SECURITY.md) · [integration checks](docs/verification.md) · [operations](RECOMMENDATIONS.md) · [MIT license](LICENSE) · [credits](CREDITS.md) · [third-party notices](THIRD-PARTY-LICENSES.md)

## Q&A

<details>
<summary><strong>i installed it. where's the password?</strong></summary>

use the file matching your login, `viewer` or `operator`. the installer defaults to `/var/lib/alya-soc/data/events.json.access/`. the source runner defaults to `data/events.json.access/` inside the checkout. the lab uses `$lab/events.json.access/`

those are three different sets of credentials. keep the files private. if one leaked, follow the [rotation guide](SECURITY.md#which-key-did-i-leak)

</details>

<details>
<summary><strong>ok but did it actually block the IP?</strong></summary>

idk yet. seeing the alert here tells you ALYA got it

check the decision in CrowdSec. then check that your bouncer actually applied it. the [fleet guide](docs/fleet.md) walks through installing the stock nftables bouncer and checking each server. [here’s how to test delivery and access](docs/verification.md)

</details>

<details>
<summary><strong>why does the sidebar say 39 pending when i only see 2?</strong></summary>

the sidebar counts pending alerts across the latest 5,000 loaded events. the cards and chart count individual events after filtering. the queue can group a bunch of those into one row per IP or local finding category. try **All time** and **Reset filters** under **Alerts** if something looks missing

btw one alert can be both critical and pending. don’t add those cards together

</details>

<details>
<summary><strong>wait six requests a day for everyone?</strong></summary>

by default you get six routine model requests per UTC day. shared across the queue. if you use five and someone else uses one, welp, that's it till midnight UTC

automatic assessments and follow-ups on [active high-risk alerts](#routine-and-high-risk-requests) have no daily cap in ALYA. the console tells you which limit applies before you send

**uncapped can still get expensive.** set a spending limit with your provider if they offer one

**Investigate with agent** uses two or three routine attempts even during an incident. the local **Check what's happening** button uses zero with the model checkbox off

</details>

<details>
<summary><strong>critical alert. where’s the report?</strong></summary>

start with `show ID`. still pending? flagged? already reserved? recent enough for the next scan?

then check the provider profile, shadow mode, resource mode, model access, cooldown and provider quota. a high score alone doesn't guarantee a request

</details>

<details>
<summary><strong>why am i getting 400, 405 or 413?</strong></summary>

check the method and the body that actually went over the wire. POST one object with all three required fields. keep it within 64 KiB. check for extra brackets if you copied the CrowdSec template

got a `500`? look at the queue. check free space and directory permissions

</details>

<details>
<summary><strong>Falco or Suricata saw something. why is Host findings empty?</strong></summary>

check the original report in journald as the ALYA service account. check the [source name and message format](docs/host-monitoring.md#journal-and-external-tools), `scan_host_journal` and the time of the last completed scan. the reader only sees supported messages inside its window

</details>

### Vigil and recovery

<details>
<summary><strong>Vigil says unconfirmed. should i hit it again?</strong></summary>

check Vigil first. search for the alert number and UTC time. check the readers too. if the sender can't see the case, try the intended reader before assuming it disappeared

a timeout, redirect, unexpected response or crash can leave a reservation behind. it survives a restart and blocks another submission. there's no automatic reconciliation. if you've verified the case really doesn't exist, create it manually in Vigil

got an explicit rejection instead? fix the config and reopen the alert. ALYA won't retry it as a public case

</details>

<details>
<summary><strong>i stopped it. why is the queue still in use?</strong></summary>

check for another ALYA process using the same config. if you just stopped it, check whether the service manager started it again

**DON’T DELETE THE LOCK FILE.** a second writer could lock a new file while the first still holds the old one. then both think they can write

</details>

<details>
<summary><strong>my queue disappeared after a restart. now what?</strong></summary>

pause changes and check the mount, working directory and active config. don't start copying files over the queue while a writer is running. follow [the recovery steps](SECURITY.md#the-dashboard-is-empty-after-a-restart) before resuming

</details>

<details>
<summary><strong>i pasted a key. what do i do first?</strong></summary>

revoke or rotate the exposed credential at its source. removing a message doesn't invalidate a key. follow [the steps for that credential](SECURITY.md#which-key-did-i-leak) and keep the value out of issues and screenshots

</details>
