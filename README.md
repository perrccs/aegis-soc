# AEGIS SOC

AEGIS is a Linux security console that brings host changes, CrowdSec alerts and reports from Falco, Suricata and ClamAV into one local review queue. it runs as a Go service on the machine you're watching. you can start with just that binary and a browser

one weird connection and suddenly i've got 6 tabs open trying to figure out what the hell happened at 2am. the container logs are in one place, the firewall decision is somewhere else and i'm scrolling through half an hour of journal entries looking for the same timestamp

so here's the idea. let the sensors do their jobs. keep the evidence on the box. give me a timeline i can actually read and let me decide which bits need a closer look. if the server has a quiet night i want to wake up to zero model requests

**local monitoring uses zero tokens.** you can add a model for high-risk reviews and operator questions, connect Vigil for restricted cases and use CrowdSec with a bouncer for blocking. each of those has its own setup

> [!IMPORTANT]
> AEGIS is experimental. verify collection, alert delivery and firewall enforcement separately before relying on it. keep the console and webhook on loopback.

[download for Linux](#just-give-me-the-download) · [try the local lab](#run-locally) · [install on a server](#install-on-a-server) · [security and recovery](SECURITY.md) · [Q&A](#qa)

![dark console with severity trends and synthetic alerts grouped by origin](./docs/alerts-dark.png)

[open the dark screenshot](./docs/alerts-dark.png) · [open the light screenshot](./docs/alerts-explorer.png) · [mobile view](./docs/alerts-mobile.png)

## guide

| section | what you'll find |
| --- | --- |
| [a night on one server](#a-night-on-one-server) | follow three findings from the first change through the handoff |
| [data flow](#data-flow) | the parts AEGIS owns, the ones that run independently and where the records live |
| [scoring](#how-scoring-works) | how a burst turns into a flag and when the worker checks it |
| [getting started](#just-give-me-the-download) | a verified binary, a [two-terminal lab](#run-locally) and a [persistent install](#install-on-a-server) |
| [collecting evidence](#host-monitoring) | files and sensors, [CrowdSec delivery](#connect-crowdsec) and [SSH collection](#read-the-ssh-journal) |
| [reviewing an incident](#security-console) | the queue, [chat](#ask-aegis), [Vigil](#send-an-alert-to-vigil) and [local review](#review-alerts-locally) |
| [model access](#when-the-model-gets-a-request) | request limits, [outbound data](#what-leaves-the-machine) and [provider setup](#choose-a-model-provider) |
| [operations](#service-health) | readiness, [metrics](#service-metrics), [capacity](#capacity-planning) and [verification](#testing-and-contributing) |
| [Q&A and troubleshooting](#qa) | missing alerts, unexpected counts, model bills and recovery |

## a night on one server

say we run a small web app. the app lives in a container, backups run from cron and somebody on the team just shipped a change to the backup schedule. i'm expecting a little noise tonight

at 02:15 i open AEGIS and see **scheduled task changed**, a **runtime warning** and a **network signature alert**. all three say 02:15. that looks like one hell of a coincidence until you look at the scan time

### reconstructing the timeline

here's a made-up incident. the times in the left column come from the deployment history and the original sensor records. the dashboard gives me a place to start looking

| time in UTC | evidence | what i'd check next |
| --- | --- | --- |
| 02:00 | the last file check finished | keep the previous known-good cron config handy |
| 02:03 | the deployment log shows a change under `/etc/cron.d` | compare the installed schedule, owner and command with the approved change |
| 02:06 | Falco recorded a warning in a container | read the rule and identify the workload and process that triggered it |
| 02:08 | Suricata recorded an alert on an outbound connection | check the signature, destination and flow in the original EVE record |
| 02:15 | AEGIS compared the files and read the journal | open **Host findings** and match each category to the source records |

the file check tells me something changed between two readable samples. it can't tell me the edit happened at 02:03. i got that from the deployment log. same deal with the other two rows. the timestamp on a host finding tells me when AEGIS saved it

that distinction matters here. if the backup runs at 03:00, changing its schedule at 02:03 doesn't explain a connection at 02:08. i'd check whether somebody also kicked off a manual run

### following the evidence

in this example the cron file matches the approved change exactly. the Falco event came from the deploy container and the release log shows the same process running a migration. cool. two things i can explain

the network alert is still sitting there tho. rn all i've got is the host IP and several containers share it. i need the flow details and workload logs to work out which one made the connection. if those records are gone, “idk which container made the connection” is a perfectly useful thing to put in the notes. saves the next person from chasing a guess

this is where i'd switch from the grouped view to **Individual alerts**. the host reader can save one finding per category in a scan even when several journal messages match. one runtime row can send you back to three different processes. always check the source before counting incidents

### leaving something useful for the next person

here's about as much as i'd want to read if i took over at 03:00

> cron diff matches the approved backup change. Falco warning matches the migration in the deploy log. outbound flow at 02:08 still unexplained. saved the EVE record and deployment timestamps. next step is to identify the workload using that connection

i'd leave the network finding pending. if the team uses Vigil, an operator can open a restricted case from that row and add the notes in Vigil. the connector saves the case ID locally. the person picking this up gets a specific thing to check

the entire example works with the model switched off. even a critical host finding stays in local review. AEGIS doesn't invent a source IP to tie it to a CrowdSec alert or spend tokens trying to explain the connection

## data flow

the Go process runs two local HTTP listeners, a scheduled scanner and a worker for automatic assessments. the dashboard reads the saved queue through the console listener. a second process can use the CLI to inspect the latest snapshot while the service is running

traffic takes two different paths into that queue. CrowdSec can deliver a notification as soon as a profile matches. file, TCP and journal checks run at startup and every 15 minutes by default. a sensor can raise an alert immediately and AEGIS can still take a few minutes to show it

```mermaid
flowchart TD
    C[CrowdSec Security Engine] --> H[HTTP notification]
    C --> B[CrowdSec decisions and bouncer]
    H --> V[AEGIS webhook validation]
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

### responsibilities

CrowdSec and Vigil stay stock. AEGIS owns the receiver, local checks, scoring, queue, console and model request policy. each external service keeps its own configuration, credentials and storage

| integration | what triggers it | what it does |
| --- | --- | --- |
| CrowdSec | a matching notification profile | delivers alerts to the local webhook. CrowdSec and its bouncer retain control of blocking. |
| [host monitoring](docs/host-monitoring.md) | startup and each scheduled scan when enabled | compares configuration and TCP counters and reads selected security reports. findings stay in local review. |
| SSH journal | startup and every 15 minutes by default | checks recent authentication activity and records findings locally. |
| [model provider](#choose-a-model-provider) | an eligible high-risk alert or an operator question | returns an advisory assessment. routine chat has a shared six-request daily limit. active high-risk requests have no daily cap. |
| Vigil | an operator confirms a pending alert | opens a restricted case and saves its ID. |

CrowdSec makes its own decisions. a bouncer applies them to traffic. stopping AEGIS leaves that path independent, though you can miss notifications while the receiver is down. check the sender's delivery behavior before planning downtime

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

### the life of a saved alert

a webhook can return `202` long before anyone has read the alert. the receiver has authenticated the sender, checked the body and saved the event. after that, a few different things can happen to the same record

take a high-risk alert that just got a report back. open it with `show` and you'll see separate fields for the work AEGIS did and the work you still have to do

| field | meaning | example |
| --- | --- | --- |
| `status` | human review status | `pending` |
| `ai_decision` | decision made when the alert arrived | `flagged` |
| `investigation.state` | progress of the provider request | `complete` |
| `investigation.report` | saved assessment | text for a human reviewer |

in this example the worker finished and the alert is still waiting for a person. a missing investigation means there's no saved attempt. `reserved` can mean an attempt is running or the service stopped before saving the result. `failed` leaves the evidence available for manual review

the queue also holds review history, journal cursors, case references and request reservations. that’s why switching to an empty queue changes a lot more than the list of rows on screen. the [backup guide](RECOMMENDATIONS.md#protect-the-queue) covers the state to keep together

## how scoring works

the first decision is whether an event needs a human review. the second is whether an IP-based event has enough evidence for a local flag. a flag makes it a candidate for the model worker. you can use the first two decisions for triage without configuring a model at all

### routing on arrival

| input | stored outcome | review queue |
| --- | --- | --- |
| allowlisted webhook source | level 0, `recorded` | no |
| `info` or `low` webhook | level 0, `recorded` | no |
| `medium`, `high` or `critical` webhook from another IP | level 1, `pending` | yes |
| allowlisted SSH source | skipped by the journal reader | no |
| matching SSH pattern from another IP | level 1, `pending` | yes |
| host or sensor finding | level 1, `pending`, `local_review` | yes, without an automatic model request |

the sample only allowlists `127.0.0.1`. check your own overrides. AEGIS compares individual IPs and normalizes IPv4-mapped IPv6 addresses. CIDR ranges won't work here. changing this list won't change CrowdSec's decisions

### correlation and cooldowns

three clocks affect what you'll see. the first compares evidence as it arrives, the second runs the scanner and the third limits repeated work on the same source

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

## just give me the download

there are three ways to get started. pick one for the first run so you know where the config and credentials came from

| path | start here | where the queue lives by default |
| --- | --- | --- |
| try the downloaded binary | extract the archive and run the binary below | `data/events.json` under your working directory |
| follow a controlled example | [build from source and use the lab](#run-locally) | a private temporary directory with its own ports and logins |
| keep it running after a reboot | [install the systemd service](#install-on-a-server) from a verified archive | `/var/lib/aegis-soc/data/events.json` |

### verify the archive

open [releases](https://github.com/perrccs/aegis-soc/releases) and grab the latest Linux archive for your machine plus `SHA256SUMS`. use `amd64` for `x86_64` or `arm64` for `aarch64`. check with `uname -m` if you're unsure

for example, in a fresh directory with just the amd64 download and its checksum file

```bash
sha256sum --ignore-missing -c SHA256SUMS &&
tar -xzf aegis-soc-v0.12.0-linux-amd64.tar.gz &&
./aegis-soc --version
```

check that the archive you downloaded says `OK`. substitute your actual filename if the version or architecture differs. for a temporary trial, run the following as a regular user in the extracted directory

```bash
AEGIS_PROVIDER_DIR=off ./aegis-soc --config configs/aegis.json
```

open [the console](http://127.0.0.1:8088/) on that machine and use the operator password in `data/events.json.access/operator`. the sample enables local checks, so this trial can record real host findings. the lab below disables those readers

keep the same working directory across restarts. before upgrading, back up your state and extract into a fresh directory so you don't overwrite your config. read the [upgrade instructions](SECURITY.md#first-start-and-upgrades) and [provider migration notes](docs/provider-migration.md). older downloads may lack security fixes

the examples using `./scripts/run.sh` in this guide assume a Git checkout. the release archive ships the binary and installer. run `./aegis-soc --config /absolute/path/to/config.json` from the correct working directory for the equivalent manual launch

## run locally

two terminals. four fake alerts. one flag. zero model calls

[there’s a bonus round](#one-more-thing-before-you-close-both-terminals) if you wanna see how an alert can get past authentication and still never show up

this uses a fresh queue and example IPs. it disables the host and SSH checks, clears Vigil settings and turns off model requests. the only events you should see are the ones you send. you don't need CrowdSec installed, a cloud account or a bunch of actual failed logins

you need Linux, Bash, Git, Go 1.26.12 or newer and curl

### 1. build it

```bash
git clone https://github.com/perrccs/aegis-soc.git
cd aegis-soc
go version
./scripts/build.sh
```

if you already cloned it, just run the build script from the repo. it writes `./aegis-soc`

### 2. start AEGIS in terminal A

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
unset AEGIS_VIGIL_URL AEGIS_VIGIL_TOKEN_FILE AEGIS_VIGIL_READER
AEGIS_PROVIDER_DIR=off ./scripts/run.sh --config "$lab/config.json"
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
printf 'user = "viewer:%s"\n' "$(<"$lab/events.json.access/viewer")" | curl -K - -fsS http://127.0.0.1:18080/metrics | grep '^aegis_'
```

look for `aegis_alerts_total 4`, `aegis_escalations_total 4` and `aegis_ai_flagged_total 1`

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

### one more thing before you close both terminals

the next test separates a valid webhook token from a successful delivery. we'll use the same temporary queue so you can also see which state survives a restart

the last thing we did was stop AEGIS and review ID 2. in terminal A restart it with the same lab config. if you closed that terminal, set `lab` to the original directory first. keep the Vigil variables unset like in step 2

```bash
AEGIS_PROVIDER_DIR=off ./scripts/run.sh --config "$lab/config.json"
```

in terminal B we're gonna send the same fake event three ways. keep shell tracing off so it doesn't print the webhook token

before you run it, pick which one you think actually makes it into the queue

1. a good alert with no token
2. the right token and an array with one good alert
3. the right token and the alert by itself

```bash
(
  set -eu
  set +x
  url=http://127.0.0.1:19001/webhooks/crowdsec
  event='{"source_ip":"192.0.2.23","scenario":"lab/delivery","severity":"medium"}'
  curl -sS -o /dev/null -w 'no token    %{http_code}\n' \
    -H 'Content-Type: application/json' -d "$event" "$url"
  for body in "[$event]" "$event"; do
    printf 'Authorization: Bearer %s\n' "$(<"$lab/events.json.access/webhook")" |
      curl -sS -o /dev/null -w 'with token  %{http_code}\n' \
        -H @- -H 'Content-Type: application/json' -d "$body" "$url"
  done
)
./scripts/run.sh --config "$lab/config.json" show 4
```

**expected results**

| result | how far it got |
| --- | --- |
| `401` | stopped at authentication. the receiver never needed to look at the scenario |
| `400` | the token worked. the JSON was valid too. the receiver expected an object and got a list |
| `202` | accepted and saved. now you have something to look up |

if you ran the four-alert demo once, the new event is **ID 4**. the two rejected requests didn't take an ID. look for `lab/delivery`, risk `40` and `below_threshold` to confirm delivery

the [audit log](SECURITY.md#isolation-and-audit) records authentication before the body gets checked. two requests passed authentication. only one of those had a body the receiver could save

one more check. run `./scripts/run.sh --config "$lab/config.json" show 2` again. the old review should still be there even though the counters started over

stop terminal A with Ctrl+C when you're done. the temporary directory still has the test credentials. keep it private and clean up that specific lab directory when you're finished with the records

## install on a server

start with a verified Linux release from v0.11.0 or later. the installer starts services immediately. stop any temporary trial using the same ports, check the [system requirements and privileges](docs/sensors.md#install-the-stack) and back up existing state before upgrading

### full install

use this on a supported systemd host with journald, Python 3.9+ at `/usr/bin/python3`, a running rootful Docker Engine managed by systemd and a modern eBPF-capable kernel with BTF. run it from a trusted directory other users can't modify

```bash
sudo ./scripts/install
sudo systemctl status aegis-soc.service --no-pager
sudo /opt/aegis-sensors/scripts/sensors status
```

the installer enables AEGIS and Docker at boot and starts Falco and Suricata with Docker's unless-stopped policy. Falco gets access to host processes. Suricata watches the sole IPv4 default interface unless you choose one with `--interface eno1` on the first install. only monitor traffic you're authorized to inspect

AEGIS gets broad journal read access. the Go service doesn't need the Docker socket. the installer leaves CrowdSec, the firewall bouncer, Vigil, provider credentials and ClamAV to you

first setup downloads the pinned images and rules. restarts and upgrades with the same pins reuse them. for several machines of the same architecture, [prepare one offline kit](docs/sensors.md#one-download-for-several-servers). keep the kit private and review the [redistribution terms](THIRD-PARTY-LICENSES.md#sensor-images-and-rules)

### core install

for machines without Docker or with sensors already running, use this **instead of the full install**

```bash
sudo ./scripts/install --core-only
```

this skips sensor setup and new journal grants. existing containers and permissions stay in place. [check your journal settings](docs/sensors.md#use-existing-services) and make sure the service account can actually read the sources you expect

### first start and persistence

the installed service uses `/etc/aegis-soc/config.json`. the default operator password is in `/var/lib/aegis-soc/data/events.json.access/operator`. open [the local console](http://127.0.0.1:8088/), check the first scan and [verify a known alert](docs/verification.md). check each sensor independently. a running container can be watching the wrong interface

on a fresh install leave `require_existing_state` at `false` for the first start. once you've verified the queue, credentials and audit log, set `"require_existing_state": true` in the persistent config and restart the service. keep the config outside the data volume

if the disk with your queue disappears you want AEGIS to stop. an empty dashboard looks a little too reassuring when the whole point is to find out if something went wrong. back up the file baseline too. a missing `.host-state` file can produce a new baseline on startup even with this setting enabled

[verify sensor delivery](docs/sensors.md#verify-delivery) · [add ClamAV](docs/sensors.md#add-clamav-separately) · [update rules](docs/sensors.md#updates-and-removal) · [manage several servers](docs/fleet.md)

## configure a real host

for a systemd install, edit the file selected by the service unit. for a source checkout, leave the sample in Git and put your own settings in the ignored local file. this keeps an existing copy intact

```bash
test -e configs/aegis.local.json || cp configs/aegis.json configs/aegis.local.json
chmod 600 configs/aegis.local.json
```

an explicit `--config` wins. otherwise the repository runner looks for `configs/aegis.local.json` first and uses [the sample](configs/aegis.json) if that file is missing

it loads one file over the built-in defaults. it doesn't merge the two JSON files. the model and key live in a separate profile

| setting | sample value | what to verify |
| --- | --- | --- |
| `listen_addr` | `127.0.0.1:8088` | local address for both the console and metrics. |
| `crowdsec_webhook_addr` | `127.0.0.1:9001` | match the notification target to this host and port. |
| `require_existing_state` | `false` | set to true after initial setup to require the queue, audit log and credentials. |
| `queue_path` | `data/events.json` | use a private, writable directory on persistent storage. |
| `scan_interval` | `15m` | interval between local checks. minimum accepted interval is one second. |
| `scan_host_journal` | `true` | check journal access for host and external reports. |
| `file_integrity` | `true` | verify the first baseline and protect the queue’s `.host-state` file. |
| `tcp_pressure` | `true` | verify access to the intended network namespace and procfs. |
| `scan_ssh_journal` | `true` | verify SSH authentication records are visible to the service account. |
| `resource_mode` | `normal` | use `offline` or `critical` to pause model traffic. |
| `ai_activation.minimum_risk_score` | `80` | score threshold for a local flag. |
| `ai_activation.correlation_window` | `10m` | window for comparing distinct scenario names. |
| `ai_activation.duplicate_cooldown` | `1h` | suppress repeated escalations from the same IP. |
| `ai_activation.automatic_min_interval` | `10s` | minimum spacing between automatic reservations. minimum value is one second. |
| `ai_activation.manual_only_scenarios` | `[]` | exact CrowdSec names for local review of noncritical alerts. |
| `ai_activation.daily_request_limit` | `6` | routine chat attempts per UTC day. |
| `ai_activation.daily_token_budget` | `20000` | token estimate for shadow mode only. |
| `token_budget_per_incident` | `5000` | this setting belongs at the top level of the JSON file. |

restart after editing. the runner switches to the repo root, so relative queue paths start there. when launching the binary directly from a service manager, set the working directory or use absolute paths. check model access before enabling inference

## host monitoring

open **Host monitoring → Show host findings** to see individual records. for the cron example, look for `scheduled-tasks`. the first readable scan establishes the comparison point. compare that starting state to a trusted copy before relying on future changes

![Host findings with simulated runtime, network and configuration alerts](./docs/host-monitoring.png)

[open the host screenshot](./docs/host-monitoring.png) · [setup, exact coverage and verification](docs/host-monitoring.md)

- **files** compares selected account, sudo, SSH, cron, systemd, loader and hosts settings with the last readable snapshot. the first scan sets the baseline. verify that starting point yourself
- **journal** looks for account changes, privilege activity, access denials, firewall bursts, process crashes and kernel resource warnings
- **TCP** checks for rising listen drops or SYN cookies. a busy service can do that too
- **external reports** come from Falco for process and container activity, Suricata for network alerts and optionally ClamAV for malware

file checks, host journal checks and TCP pressure default to enabled, including on upgrade. an explicit `false` for `file_integrity`, `scan_host_journal` or `tcp_pressure` turns that check off. restart AEGIS after editing and verify the baseline and journal access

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
| `timestamp` | an optional string is accepted. AEGIS uses its own receipt time for correlation. |

### notification format

CrowdSec's [HTTP example](https://github.com/crowdsecurity/crowdsec/blob/c3a73287ec372692d031e4f87176f9ccdb10ed1f/cmd/notification-http/http.yaml) sends a list. `[{...}]` still has brackets around it even when there's only one alert. [try both shapes in the lab](#one-more-thing-before-you-close-both-terminals)

this example is for a **same-host, IP-only test profile**. leave `group_threshold` at one. the [CrowdSec broker](https://github.com/crowdsecurity/crowdsec/blob/c3a73287ec372692d031e4f87176f9ccdb10ed1f/pkg/csplugin/broker.go) uses that value to split deliveries into groups

```yaml
type: http
name: aegis_local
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
2. add `aegis_local` to the profile you want. limit it to alerts with a source IP and scenario
3. look at the rendered body. check the new row in `pending` and the webhook counter
4. decide how real scenarios map to severity before you let them trigger paid requests. **the example sends everything as medium**

check [CrowdSec's docs](https://docs.crowdsec.net/docs/notification_plugins/intro/) for the right paths and profile settings on your install

in a container, `127.0.0.1` usually points back into that container. check which network namespace each process uses before changing listeners

> [!WARNING]
> put the separate webhook token in CrowdSec's protected config. **never put your model key here**. both AEGIS listeners require numeric loopback addresses. [signed delivery](SECURITY.md#crowdsec-notifications) needs a sender that can sign each request

## read the SSH journal

verify the reader separately from the timer. check the journal directly if the read failed, entries were unreadable or you hit the entry limit

run this as the account that runs AEGIS. your own account might have access the service doesn't. these are the three process names the default reader checks

```bash
journalctl --no-pager -n 5 _COMM=sshd _COMM=sshd-session _COMM=sshd-auth
```

keep that output on the host. it can include usernames and network details. check the service account's journal permissions and the process names if known logins are missing

the reader recognizes standard English OpenSSH failures and successes for password, public-key and keyboard-interactive PAM authentication. it reads up to 5,000 recent entries over 30 minutes or two scan intervals, whichever is longer. it stores the journal cursor of the last piece of evidence to avoid saving the same burst twice

long outages, heavy traffic, localized messages or a different logging format can leave gaps. on hosts without a readable systemd journal, set both `scan_ssh_journal` and `scan_host_journal` to `false`. the CrowdSec receiver and pending checks still run

### a login across two scans

here's a second example. this one shows how a real source IP changes what the worker can do. five failures and a successful login happen between scheduled reads. the timer starts when the service does

| time | observation | what AEGIS can infer |
| --- | --- | --- |
| 09:00 | a scan finishes with no pending findings | nothing requires a request |
| 09:03–09:06 | five SSH authentications fail from the same source | a burst of failures is worth recording |
| 09:07 | an SSH authentication succeeds from that IP | the sequence warrants closer attention |
| 09:15 | the next scan reads the sequence | one critical SSH event can enter the queue at risk 90 |
| 09:15 | the worker evaluates the event | a configured provider, eligible mode and available cooldown can permit one assessment |
| 09:30 | the journal window overlaps the previous check | the stored journal cursor prevents saving the same evidence again |

if all six messages are there when the reader checks, you can get one critical event. if it already saved the failures on an earlier pass, the later success can show up separately. keep both rows in view

the login in the example succeeded at 09:07. the next journal read was at 09:15. that's eight minutes before the reader even saw it

change the scan interval and you change that wait. you also change how often you're asking the host to read the journal. a faster timer won't fix a service account that can't see SSH entries

CrowdSec notifications come in separately. if the webhook accepts an alert at 09:07, AEGIS can save and score it right then. the model worker still has its own checks

### checking the account behind the IP

the reader groups these messages by IP and leaves the username out of the summary. two people behind one office VPN can look like one source. the next few minutes are where the original journal earns its keep

**09:16** you open the dashboard. risk 90. five failures and a success

**09:17** you check the journal on the host. the failures were for an old service account. the successful login used a different account. both came through the office VPN

**09:19** you confirm the successful login with the person doing maintenance. the failed logins line up with a scheduled task still using an old config

ok. so you can explain the login. you still have a broken task to fix. i'd record how i verified both and check that the failures actually stop after the fix

now change one detail

**09:19** the person who owns the account says “i haven't logged in today”

same IP. same score. now it's “oh shit, who opened that session?”

i'd keep the alert pending, preserve the original logs and check which account, key or authentication method opened the session. then look for what that session did. if nobody can account for it, follow your incident response process. if you're using Vigil, [open a restricted case](#send-an-alert-to-vigil) and check who can see it

the dashboard can look identical in both examples. tbh the most useful thing i did here was ask the account owner

a useful model question here is “give me two explanations that fit these facts and tell me what evidence would separate them.” if it tells me the same person failed five times and then got in, i'm going back to the journal. the summary it saw doesn't establish that

## security console

open [the dashboard on 8088](http://127.0.0.1:8088/) locally or use [18080](http://127.0.0.1:18080/) for the lab. the first start creates separate credentials under `<queue_path>.access/`. read the matching file privately. use **viewer** for read access or **operator** to chat and open cases. metrics need a login too. keep the console off public proxies. see [roles and password rotation](SECURITY.md)

### reading the queue

[dark screenshot](./docs/alerts-dark.png) · [light screenshot](./docs/alerts-explorer.png) · [mobile screenshot](./docs/alerts-mobile.png)

the screenshots use simulated alerts. the actual console reads up to 5,000 recent events and refreshes every 30 seconds while visible with the detail panel closed. pick **Dark**, **Light** or **System** beside search. on mobile tap the half-filled circle. your browser remembers the choice when local storage is available

i usually start on the volume chart. pick a time window, open the breakdown and narrow things down to one source or scenario. then look through the individual events before deciding which one needs attention

- **Alerts** starts with the last 24 hours. hit `/` and type an IP, a finding or an id like `#251`. on mobile swipe the navigation row sideways for more views
- **Breakdown** shows which origins and scenarios made up that spike. click a legend entry for an exact match, then switch to **Individual alerts** to see the order things happened in
- **Filters** lets you narrow it down by status, severity, source and decision. switching views clears those filters and your search but keeps the time window
- **Host findings**, **CrowdSec** and **SSH Journal** each show one source. expand **Host monitoring** to check what the last scan actually read. **Metrics** opens the Prometheus endpoint
- **Investigations** includes failed attempts. **Vigil cases** only shows alerts with a case reference in this queue
- **Export** gives you filtered JSON summaries. local messages, journal cursors and report text stay out. **source IPs are still in the export**

### from a group to one event

each group shows the highest severity and risk alongside the latest time and finding. a critical event at 09:03 and a medium event at 09:07 from the same IP can produce a single critical row stamped 09:07. one pending record keeps the group pending

click the row to read the timeline. start with the local evidence and then compare it with any saved assessment. here's alert #251 with a simulated report. keep that number in mind when you look at the local check below

![AEGIS evidence, assessment and timeline panel](./docs/investigation.png)

[open the investigation screenshot](./docs/investigation.png)

## ask AEGIS

sign in as an operator and hit **Ask AEGIS** beside refresh. you can use the local checks with an empty queue and no provider. start in main chat with this

> check whats happening

that runs a local check. zero tokens. you get the last hour of pending level 1 alerts, which one scored highest, when the SSH reader last ran and whether systemd sees CrowdSec, its firewall bouncer and ClamAV running. service results can be up to 15 seconds old

**unknown** means AEGIS couldn't verify the result. the service check can tell you a bouncer is running. verifying a particular decision still takes a look at the actual firewall

![Ask AEGIS recommends reviewing alert 251 after checking recent activity without a model](./docs/operator-chat.png)

[open the main chat screenshot](./docs/operator-chat.png)

btw the local check picked #251 because it was the highest scoring pending alert in the last hour. the dashboard said “Chat disabled” because no model was configured. the local check still worked and used zero tokens

- **side question** keeps a separate draft and transcript. switch back to main and your half-written question is still there
- **security updates** reads the last maintenance snapshot. AEGIS checks the existing Ubuntu update notice, reboot marker and ClamAV daily file timestamp at startup and every six hours. other distros may show unknown. it doesn't install patches or scan files
- **threat news** shows up to three dated Microsoft Threat Intelligence headlines. set `"threat_feed": true` in your config and restart to opt in. someone writing about malware doesn't mean it's on your server

tick **Ask model to explain this snapshot** to send your question and a fresh summary to the configured provider. previous messages stay out of it. this always uses the routine allowance when sent, even if there's a critical alert. with an empty queue there's nowhere to save a reservation yet so you still get the local results

### agent review

type a question in **main chat** or **side question** and click **Investigate with agent**. Enter uses **Send**. leave the model checkbox unchecked for a local snapshot

> check what's happening and compare it to the previous hour

in this example the model asked for recent alerts and monitoring status. after reading those results it asked for the previous hour too. look at the local observations above the reply. the SSH reader was off. even a perfect count of the queue can’t tell you what happened in a journal AEGIS never read

![agent review with three local observations and a separate model answer](./docs/agent-review.png)

[open the agent screenshot](./docs/agent-review.png) · simulated provider and synthetic alerts

the model chooses from six read-only checks. it can summarize host findings and coverage, look at pending alerts, compare two hours of pending counts, check monitoring and SSH collection, read service status or check cached maintenance notices. the counts exclude reviewed alerts. it can’t type commands into a shell, create VMs, probe for vulnerabilities, scan files or change firewall rules

you can ask a follow-up. the provider gets this question, the selected results and excerpts from up to two earlier successful agent exchanges in the same thread. **side question** keeps its own context. reload to clear both

a completed review takes **two or three routine requests**. you need a saved alert, a configured model that follows JSON instructions and at least two routine requests left. if the model asks for an unknown check or repeats one, AEGIS stops. you can also hit **Stop review**. requests already reserved still count

### alert chat

open one alert and hit **Ask AEGIS** there. you can jump back to that conversation from main chat. “check what's happening” still runs the local host check

i'd start with “what contributed to the score?” then “what do i still need to check myself?”

**Overview** has the local rule and saved report. the console checks progress every four seconds so you might miss a quick step. the status bar shows the last scan, matching source groups and how many routine requests you have left

watching that update costs zero tokens

[pick a provider](#choose-a-model-provider) first. check the host and model shown in chat before you send anything

**use a test queue the first time.** the service scans on startup. if you give it a real queue full of eligible alerts it can start making requests immediately

![two follow-up questions about a simulated incident](./docs/alert-chat.png)

[open the chat screenshot](./docs/alert-chat.png) · this example uses a simulated local model. saved reports stay out of the prompt

alert chat sends your question, parts of up to two previous model exchanges and a summary of the alert. AEGIS leaves out the raw payload and source IP. anything you type yourself goes with your question. **DON’T PASTE SECRETS INTO CHAT**

reload and the chat clears from browser memory. the daily count stays in the queue. you can see what the worker did and read the model's explanation. replies are advice. private reasoning traces aren't displayed

## send an alert to Vigil

Vigil is optional. get a test alert into the dashboard before connecting a case system. [first start and upgrades](SECURITY.md#first-start-and-upgrades) covers the local setup

use a trusted Vigil install with restricted cases enabled. demo mode refuses them. check your version against the [Vigil API we tested](https://github.com/Vigil-SOC/vigil/blob/9148923fbed6232ee4f02cf0266e8a356ac3431d/core/api/v1/cases_router.py)

you need two things from Vigil

- a dedicated token with `cases.read` and `cases.write`
- the intended reader’s **principal ID**. the account submitting the case can lose access as soon as it's created

store the token outside the repo. the AEGIS service user should own the file with mode `0600`. stop the old process first. set all three variables where you launch AEGIS and replace the example origin and reader

```bash
export AEGIS_VIGIL_URL=https://vigil.example.org
export AEGIS_VIGIL_TOKEN_FILE="$HOME/.config/aegis/vigil.token"
export AEGIS_VIGIL_READER=person-id-from-vigil
./scripts/run.sh
```

sign in as **operator** and open a pending test alert. hit **Create restricted Vigil case**. cancel it once and verify no case appeared

now confirm it. check the case ID in Vigil as the intended reader. try an unrelated account too. that account shouldn't see it. a dashboard viewer can't submit cases

on confirmation AEGIS sends one `POST /api/v1/cases` with the alert number, UTC receipt time, risk score, priority, reader ID and fixed case text. zero model calls

the finding list is empty on purpose. alert 42 in AEGIS and finding 42 in Vigil could be completely unrelated. the IP, raw messages, chat and model report stay out of that request

AEGIS remembers the case ID. comments and status changes stay in Vigil

if the result says **unconfirmed**, check Vigil as the intended reader before doing anything else. [recovery steps](#vigil-and-recovery)

## review alerts locally

use the same `--config` as the running service for every command. otherwise you can end up looking at a completely different queue

| command | what it does | concurrent with service |
| --- | --- | --- |
| `./scripts/run.sh pending` | show up to 20 pending alerts, oldest first | yes |
| `./scripts/run.sh pending 50` | adjust the display limit from 1 to 1,000 | yes |
| `./scripts/run.sh show 2` | print the complete event, including any assessment | yes |
| `./scripts/run.sh review 2` | mark a pending event reviewed and update its timestamp | stop the writer first |

you can read the latest saved snapshot while AEGIS runs. marking an alert reviewed writes to it

the service keeps its own copy in memory and holds an exclusive writer lock in a sibling `.lock` file. if another process edited the snapshot, the service could overwrite that change on its next save

pause upstream notifications where possible. stop AEGIS, review the right IDs, restart it and check delivery. leave the lock file alone. Linux releases the lock when the writer exits

reviewing a row keeps the history. it won't free up disk space

## when the model gets a request

getting a webhook doesn't start a model call. AEGIS saves the event and replies to the sender

the scheduled check decides what qualifies for automatic review. in main chat, **Send** runs the local check unless you ask for a model explanation. **Investigate with agent** starts a separate model review

### choose a mode

| goal | configuration | result |
| --- | --- | --- |
| run locally | `AEGIS_PROVIDER_DIR=off` | local scores, flags and scheduled checks |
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

| request | AEGIS daily limit |
| --- | --- |
| routine chat across the entire queue | six attempts, reset at midnight UTC |
| Investigate with agent | two or three routine attempts per completed review, even during a high-risk incident |
| chat about a qualifying high-risk event | uncapped while eligible |
| automatic high-risk assessments | uncapped across incidents, one attempt per event with a per-IP cooldown |

the high-risk exception follows the selected alert. it has to be a recent pending, flagged level 1 event from CrowdSec or the SSH journal. the score must reach both 80 and the configured threshold. the source still has to pass policy and the event must fall inside the scan window, normally the last hour

mark it reviewed and the exception ends. other alerts still have their own eligibility checks

routine attempts count even if the provider errors out. restarting with the same queue keeps the count. upgrading from the old token accounting to v0.3.0 starts a fresh counter

the client asks for at most 512 output tokens per request. shadow mode has its own token budget

**there's no daily spending cap for live high-risk requests in AEGIS.** only give trusted users and senders access to the dashboard and webhook. set a spending limit with your provider if they offer one

a failed or interrupted attempt keeps its reservation. AEGIS won't automatically retry the same event. three consecutive client failures pause requests for 30 minutes

that pause lives in memory. reservations live in the queue and survive a restart. switching files or restoring an older snapshot can lose that history

## what leaves the machine

with Vigil settings and model credentials unset and no profile selected, AEGIS processes alerts locally. CrowdSec handles its own upstream connections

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

the report is text for a human reviewer. AEGIS can't run commands from the report, change your firewall or forward that report to Vigil. check the full local record before sharing it. there's usually more in there than the model saw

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

use the base URL in the table. AEGIS adds `/chat/completions`, `/responses`, `/messages`, `/models/{model}:generateContent` or `/chat` for you

for Gemini give it the bare model ID without `models/`. on Azure use your resource hostname and the deployment name

check the endpoint and model capabilities together. AEGIS needs system instructions, non-streaming text and support for the output limit. Chat Completions sends `max_tokens`. for a different payload, signed auth or a required query string, use a trusted gateway that speaks one of the supported formats. AEGIS won't silently send the same alert to another provider if the first one fails

[credential safety](SECURITY.md#model-credentials) · [migrating existing installations](docs/provider-migration.md)

### create a remote profile

do the [local lab](#run-locally) first. look through pending alerts before connecting a real queue. the startup scan can make requests right away

run this in Bash as the service user after building AEGIS. use a fresh directory for every destination. verify the hostname **before** you enter the key

```bash
(
  set -euo pipefail
  set +x
  umask 077
  root="$HOME/.config/aegis/providers"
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
  AEGIS_PROVIDER_DIR="$dir" ./scripts/run.sh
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
  dir="$HOME/.config/aegis/providers/ollama"
  mkdir -p "$(dirname "$dir")"
  mkdir "$dir"
  printf '%s\n' ollama > "$dir/protocol"
  printf '%s\n' http://127.0.0.1:11434/api > "$dir/base-url"
  read -rp 'Installed model ID: ' model
  printf '%s\n' "$model" > "$dir/model"
)
```

keyless profiles need a numeric loopback address. leave the `key` file out entirely. check where the local server sends requests too. AEGIS can't control what that server does next

### restart or switch

```bash
AEGIS_PROVIDER_DIR="$HOME/.config/aegis/providers/ollama" ./scripts/run.sh
```

replace `ollama` with your profile name. in a service manager use the full absolute directory path

reload the dashboard after restarting and verify the host and model shown in **Ask AEGIS** before sending a question. a tab from before the restart can't send your old conversation

saved reports stay available locally and out of chat prompts. switching profiles keeps the queue's routine count and previous reservations

restart with `AEGIS_PROVIDER_DIR=off` to turn off the provider. local scans keep running. you can also pause requests with `offline` resource mode while keeping the profile loaded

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
| `/-/ready` | HTTP 200 with `{"ready":true,"problems":[]}` | read the HTTP 503 response and follow the [recovery guide](RECOMMENDATIONS.md#readiness-failures). |
| either endpoint without credentials | HTTP 401 | use a local viewer credential. |

readiness looks for a completed local scan within two scan intervals or 30 seconds, whichever is longer. it checks for journal errors, unexpected queue or audit changes and unresolved write failures too

empty reads and hitting the journal entry limit are separate coverage warnings. the readiness check doesn't write files, send a test alert, call your provider or check the firewall

i'd still want to see one known alert travel all the way from the sender to the dashboard. then i'd verify the decision on the CrowdSec side

## service metrics

on a normal install you can get the counters here

```bash
curl -u viewer -fsS http://127.0.0.1:8088/metrics | grep '^aegis_'
```

counters appear on first use and reset on restart. compare the same time window. a missing counter in a fresh process can just mean that thing hasn't happened yet

| counter | what it tells you |
| --- | --- |
| `aegis_alerts_total` | webhook events saved successfully |
| `aegis_escalations_total` | webhook events routed to level 1 |
| `aegis_ai_flagged_total` | webhook events flagged by the live-mode arrival policy |
| `aegis_ai_cooldown_total` | webhook escalations suppressed by the local cooldown |
| `aegis_queue_errors_total` | webhook writes that failed |
| `aegis_scans_total` | periodic checks that reached the local findings stage |
| `aegis_scan_findings_total` | findings logged for a new or changed source group |
| `aegis_journal_findings_total` | SSH findings saved from the journal |
| `aegis_journal_incomplete_total` | reads with unreadable entries or at the 5,000-entry limit |
| `aegis_host_findings_total` | new host findings stored |
| `aegis_host_critical_total` | critical host findings stored |
| `aegis_host_coverage_warnings_total` | host scans with gaps or no visible journal entries when enabled |
| `aegis_journal_errors_total` | journal collection or storage errors |
| `aegis_automatic_deferred_total` | times the worker paused for request spacing. one event may cause multiple pauses. |
| `aegis_model_requests_total` | automatic and manual attempts across providers |
| `aegis_chat_requests_total` | manual attempts included in the model total |
| `aegis_model_errors_total` | failed assessment calls |

compare the request counters with your provider bill for the same week. then read a few reports. personally idc how detailed a report is if it just repeats the alert back to me. i wanna know if it pointed me to something i would've missed

## capacity planning

get a baseline on a normal day. run the same commands again when alerts are coming in fast

```bash
free -h
vmstat 1 5
ps -C aegis-soc -o pid,pcpu,rss,etime
du -h data/events.json
df -h data
```

start with the receiver and local checks. watch available memory, the later swap-in and swap-out samples, process RSS and free disk space. add heavier services one at a time or you'll be guessing which one changed things

### queue growth

check the queue size. AEGIS keeps every event in memory and writes a replacement snapshot on each change. even if you ask the CLI for ten rows it still loads the file

- leave space for the current file, a replacement and whatever comes in next
- one writer per file. keep private backups outside Git
- plan downtime before rewriting the snapshot gets painfully slow
- when archiving, keep unresolved events and recent reservations. a fresh file starts over on IDs and spending history
- follow the [queue maintenance guide](RECOMMENDATIONS.md#protect-the-queue) for backup and restoration steps.

nothing expires automatically. if you move storage later, keep the review status, journal cursors, reservations and case references with the events

## testing and contributing

start with the [verification record](docs/verification.md) for the checks already run and the ones that depend on your own deployment

to run the checks yourself, use Linux with Go and a C compiler for the race detector. the [live worker tests](internal/scheduler/live_test.go) use synthetic authentication messages and an in-process HTTP server. no paid credentials needed

```bash
./scripts/check.sh
```

### source map

pick one alert and follow it through these files

| stop | source | what to look for |
| --- | --- | --- |
| 1 | [entry point](cmd/integration/main.go) | active config, queue lock and listeners |
| 2 | [webhook](internal/ingestion/ingestion.go) and [SSH reader](internal/scheduler/journal.go) | validation and event creation |
| 3 | [policy](internal/policy/policy.go) | allowlist and escalation rules |
| 4 | [scheduler](internal/scheduler/scheduler.go) | risk scores and cooldowns |
| 5 | [queue](internal/queue/queue.go) | snapshot writes and error handling |
| 6 | [periodic scanner](internal/scheduler/scan.go) | source grouping and local findings |
| 7 | [investigation worker](internal/scheduler/investigate.go) and [reservations](internal/queue/investigation.go) | eligibility checks and saved reservations |
| 8 | [model client](internal/provider/client.go) | outbound fields, request limits and response validation |
| 9 | [review CLI](cmd/integration/review.go) | event lookup and manual review |

### license and distribution

original AEGIS code is MIT. keep the [copyright and license](LICENSE) with it. run `./scripts/package.sh` on Linux to package a binary. the archive in `dist/` includes the Go license and the [third-party notices](THIRD-PARTY-LICENSES.md)

CrowdSec and Vigil run separately. the offline sensor cache has its own rules for redistribution. keep it out of public releases

[downloads](https://github.com/perrccs/aegis-soc/releases) · [contributing](CONTRIBUTING.md) · [release notes](CHANGELOG.md) · [security and upgrades](SECURITY.md) · [integration checks](docs/verification.md) · [operations](RECOMMENDATIONS.md) · [MIT license](LICENSE) · [credits](CREDITS.md) · [third-party notices](THIRD-PARTY-LICENSES.md)

## Q&A

[setup and access](#setup-and-access) · [alerts and enforcement](#alerts-and-enforcement) · [models and cost](#models-and-cost) · [delivery and collection](#delivery-and-collection) · [Vigil and recovery](#vigil-and-recovery)

### setup and access

<details>
<summary><strong>do i need all of this just to try it?</strong></summary>

nope. the [binary](#just-give-me-the-download) can run local checks on its own. the [lab](#run-locally) even supplies the alerts. add sensors when you know which gaps you want to cover

</details>

<details>
<summary><strong>i installed it. where's the password?</strong></summary>

use the file matching your login, `viewer` or `operator`. the installer defaults to `/var/lib/aegis-soc/data/events.json.access/`. the source runner defaults to `data/events.json.access/` inside the checkout. the lab uses `$lab/events.json.access/`

those are three different sets of credentials. keep the files private. if one leaked, follow the [rotation guide](SECURITY.md#which-key-did-i-leak)

</details>

<details>
<summary><strong>i changed the JSON and literally nothing happened</strong></summary>

check how you started AEGIS. systemd normally uses `/etc/aegis-soc/config.json`. the repo runner prefers `configs/aegis.local.json` over the sample. an explicit `--config` wins. restart after editing the active file

</details>

<details>
<summary><strong>why doesn't 8080 work anymore?</strong></summary>

the default console moved to `8088` after v0.5.0 so CrowdSec can keep its local API port. your local overrides still win. check the address Prometheus scrapes too

</details>

<details>
<summary><strong>something’s already on port 9001. now what?</strong></summary>

run `ss -ltn` to see what's listening. change `crowdsec_webhook_addr` to a free loopback port in your local JSON and update the sender too

`listen_addr` moves the dashboard and metrics. easy one to mix up

</details>

### alerts and enforcement

<details>
<summary><strong>ok but did it actually block the IP?</strong></summary>

idk yet. seeing the alert here tells you AEGIS got it

check the decision in CrowdSec. then check that your bouncer actually applied it. the [fleet guide](docs/fleet.md) walks through installing the stock nftables bouncer and checking each server. [here’s how to test delivery and access](docs/verification.md)

</details>

<details>
<summary><strong>why does the sidebar say 39 pending when i only see 2?</strong></summary>

the sidebar counts pending alerts across the latest 5,000 loaded events. the cards and chart count individual events after filtering. the queue can group a bunch of those into one row per IP or local finding category. try **All time** and **Reset filters** under **Alerts** if something looks missing

btw one alert can be both critical and pending. don’t add those cards together

</details>

<details>
<summary><strong>why does the newest alert say medium when the group says critical?</strong></summary>

say a critical alert came in at 09:03 and a medium one at 09:07 from the same IP. the group keeps the highest severity and risk. the time and scenario come from the newest alert. one pending record keeps the group pending

so yeah that row can show 09:07 and critical together. open the timeline before assuming which event did what

</details>

<details>
<summary><strong>how is a report complete while the alert is still pending?</strong></summary>

the model finished. you haven't reviewed it yet. both can be true

open the timeline, check the evidence and [mark the event reviewed](#review-alerts-locally) once you've finished. a model reply can't close an alert for you

</details>

<details>
<summary><strong>two alerts scored 80. why did only one get flagged?</strong></summary>

the first one qualified. the next one arrived during cooldown. you keep the evidence for both. in the lab, `show 2` gives you the flag and `show 3` gives you the repeat. the scanner can mention ID 3 because it logs the newest event for the group

</details>

<details>
<summary><strong>what if AEGIS goes down?</strong></summary>

CrowdSec can keep detecting and blocking while AEGIS is stopped. whether you get the notifications you missed depends on the sender

on restart, check the [last successful scan](#service-health), compare the original logs with the queue and verify delivery again. the journal readers have bounded windows. a long gap can leave missing evidence

</details>

### models and cost

<details>
<summary><strong>wait six requests a day for everyone?</strong></summary>

by default you get six routine model requests per UTC day. shared across the queue. if you use five and someone else uses one, welp, that's it till midnight UTC

automatic assessments and follow-ups on [active high-risk alerts](#routine-and-high-risk-requests) have no daily cap in AEGIS. the console tells you which limit applies before you send

**uncapped can still get expensive.** set a spending limit with your provider if they offer one

**Investigate with agent** uses two or three routine attempts even during an incident. the local **Check what's happening** button uses zero with the model checkbox off

</details>

<details>
<summary><strong>can i open an old critical alert and get unlimited chat?</strong></summary>

nope. the exception only applies to the alert you selected. it has to be a pending, flagged level 1 event from CrowdSec or the SSH journal. the score needs to hit both 80 and your configured threshold. the source still has to pass policy and the event has to be recent enough for the scan, normally within the last hour

mark it reviewed and the exception ends. other alerts still have their own eligibility checks

</details>

<details>
<summary><strong>do i need shadow mode?</strong></summary>

nope. leave it off for normal use. use `AEGIS_PROVIDER_DIR=off` to run local checks without a model. shadow mode is for simulating which arrivals might trigger requests

</details>

<details>
<summary><strong>can the agent run a command from an alert?</strong></summary>

no. the model can choose from six read-only checks during an [agent review](#agent-review). it has no terminal. treat the reply as advice and verify the original evidence

</details>

<details>
<summary><strong>critical alert. where’s the report?</strong></summary>

start with `show ID`. still pending? flagged? already reserved? recent enough for the next scan?

then check the provider profile, shadow mode, resource mode, model access, cooldown and provider quota. a high score alone doesn't guarantee a request

</details>

### delivery and collection

<details>
<summary><strong>why am i getting 400, 405 or 413?</strong></summary>

check the method and the body that actually went over the wire. POST one object with all three required fields. keep it within 64 KiB. check for extra brackets if you copied the CrowdSec template

got a `500`? look at the queue. check free space and directory permissions

</details>

<details>
<summary><strong>scans keep going up but SSH is empty?</strong></summary>

ngl this one's easy to miss. the timer can run with the reader disabled or failing. check the journal error counter and service logs. test permissions as the service account

even a successful read of four failures falls short of the five-failure rule. use the synthetic tests in the repo. don't generate real failed logins to test this

</details>

<details>
<summary><strong>Falco or Suricata saw something. why is Host findings empty?</strong></summary>

check the original report in journald as the AEGIS service account. check the [source name and message format](docs/host-monitoring.md#journal-and-external-tools), `scan_host_journal` and the time of the last completed scan. the reader only sees supported messages inside its window

</details>

<details>
<summary><strong>ready says 200. can i ignore the coverage warnings?</strong></summary>

no. empty reads and hitting the journal entry limit are separate coverage warnings. the readiness check doesn't write files, send a test alert, call your provider or check the firewall

i'd still want to see one known alert travel all the way from the sender to the dashboard. then i'd verify the decision on the CrowdSec side

</details>

### Vigil and recovery

<details>
<summary><strong>Vigil says unconfirmed. should i hit it again?</strong></summary>

check Vigil first. search for the alert number and UTC time. check the readers too. if the sender can't see the case, try the intended reader before assuming it disappeared

a timeout, redirect, unexpected response or crash can leave a reservation behind. it survives a restart and blocks another submission. there's no automatic reconciliation. if you've verified the case really doesn't exist, create it manually in Vigil

got an explicit rejection instead? fix the config and reopen the alert. AEGIS won't retry it as a public case

</details>

<details>
<summary><strong>i stopped it. why is the queue still in use?</strong></summary>

check for another AEGIS process using the same config. if you just stopped it, check whether the service manager started it again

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
