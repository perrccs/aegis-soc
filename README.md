# AEGIS SOC

**what changed on my server while i was asleep?**

say a new cron job shows up at 2am. a few minutes later Falco flags a process in a container and Suricata catches suspicious traffic leaving the box

first thing i'd check is whether we shipped anything at 2am. then i'd pull up the original alerts and compare the times. three things happening close together could be related. could also be a very normal deploy and one very weird connection

that's what i built AEGIS for. it's a Linux security dashboard that puts host changes, CrowdSec alerts and reports from your sensors in one place. you can review the evidence, ask for a second opinion and open a restricted case in Vigil

| what are you trying to catch? | where to start |
| --- | --- |
| changed accounts, sudo rules, scheduled jobs or systemd files | [built-in file checks](docs/host-monitoring.md) |
| privilege changes, denied access, process crashes or suspicious SSH logins | [local journal checks](docs/host-monitoring.md#journal-and-external-tools) |
| connection pressure and dropped connections | [TCP counters](docs/host-monitoring.md) |
| unusual process or container activity | [Falco](docs/sensors.md) |
| network signatures or malware detections | [Suricata and optional ClamAV](docs/sensors.md) |
| repeated abuse against a web app, proxy or another service | [CrowdSec](#connect-crowdsec) with the right log sources and collections |
| which servers are healthy and which have firewall rules loaded | [fleet checks and enforcement](docs/fleet.md) |

CrowdSec sends alerts as they happen. local scans run at startup and every 15 minutes by default. external detections depend on the sensors you actually run

**how many tokens does that cost?** zero for local monitoring. if you connect a provider, [eligible high-risk events](#when-the-model-gets-a-request) can trigger a review. you can ask questions too

> still experimental. test the whole path on your own systems before relying on it

[just let me try it](#run-locally) · [show me the dashboard](#security-console) · [when does it use tokens](#when-the-model-gets-a-request) · [what gets sent out](#what-leaves-the-machine) · [did you test it](docs/verification.md)

**something already went wrong?** [i pasted a key](SECURITY.md#which-key-did-i-leak) · [my queue disappeared](SECURITY.md#the-dashboard-is-empty-after-a-restart) · [the dashboard loads but is it scanning](#service-health)

## so whats stock and what did we actually build

CrowdSec and Vigil stay stock. we're building the connector, the dashboard and the logic that decides when to ask a model for help

[set up CrowdSec](#connect-crowdsec) · [connect Vigil](#send-an-alert-to-vigil) · [pick a model](#choose-a-model-provider)

| Integration | What triggers it | What it does |
| --- | --- | --- |
| CrowdSec | A matching notification profile | Delivers alerts to the local webhook. CrowdSec and its bouncer retain control of blocking. |
| [Host monitoring](docs/host-monitoring.md) | Startup and each scheduled scan when enabled | Compares configuration and TCP counters and reads selected security reports. Findings stay in local review. |
| SSH journal | Startup and every 15 minutes by default | Checks recent authentication activity and records findings locally. |
| [Model provider](#choose-a-model-provider) | An eligible high-risk alert or an operator question | Returns an advisory assessment. Routine chat has a shared six-request daily limit. Active high-risk requests have no daily cap. |
| Vigil | An operator confirms a pending alert | Opens a restricted case and saves its ID. |

[Downloads](https://github.com/perrccs/aegis-soc/releases) · [Contributing](CONTRIBUTING.md) · [Release notes](CHANGELOG.md) · [Security and upgrades](SECURITY.md) · [Integration checks](docs/verification.md) · [Operations](RECOMMENDATIONS.md) · [MIT License](LICENSE) · [Credits](CREDITS.md) · [Third-party notices](THIRD-PARTY-LICENSES.md)

## putting this on an actual server?

do the [local test](#run-locally) first. seriously

on a fresh install leave `require_existing_state` at `false` for the first start. check the first scan and send a test alert. once you know it works, set `"require_existing_state": true` in your persistent local config and restart. keep that config outside the data volume

why? if the disk with your queue disappears you want AEGIS to stop. an empty dashboard would look a little too reassuring

already have data? read [upgrade and recovery](SECURITY.md#first-start-and-upgrades) before replacing anything

### ok but did it actually block the ip

idk yet. seeing the alert here tells you AEGIS got it

check the decision in CrowdSec. then check that your bouncer actually applied it. the [fleet guide](docs/fleet.md) walks through installing the stock nftables bouncer and checking each server. [here’s how to test delivery and access](docs/verification.md)

## what else does it watch

back to that 2am cron job. open **Host monitoring → Show host findings** and look for `scheduled-tasks`. the first scan sets a baseline so double check what was already there

![Host findings with simulated runtime, network and configuration alerts](./docs/host-monitoring.png)

[Open the host screenshot](./docs/host-monitoring.png) · [setup, exact coverage and verification](docs/host-monitoring.md)

- **files** compares selected account, sudo, SSH, cron, systemd, loader and hosts settings with the last readable snapshot. the first scan sets the baseline. verify that starting point yourself
- **journal** looks for account changes, privilege activity, access denials, firewall bursts, process crashes and kernel resource warnings
- **TCP** checks for rising listen drops or SYN cookies. a busy service can do that too
- **external reports** come from Falco for process and container activity, Suricata for network alerts and optionally ClamAV for malware

**upgrading?** file checks, host journal checks and TCP pressure now turn on automatically even if your config never mentioned them. setting `file_integrity`, `scan_host_journal` or `tcp_pressure` to `false` still turns that check off. restart AEGIS and verify the baseline and journal access

## ok so what do i actually need

**just trying it out?** [run AEGIS](#run-locally). you get the local checks without Docker or a model key

**putting it on a server?** grab the [Linux download](#just-give-me-the-download). v0.11.0 and newer ship the installer, pinned sensor definitions and configs. on a supported systemd host with Docker, Python 3, journald and kernel BTF, run this from the verified download

```bash
sudo ./scripts/install
```

that starts AEGIS, Falco and Suricata and enables them at boot. Falco gets access to host processes, Suricata watches the default network interface and AEGIS gets broad journal read access. [check the requirements](docs/sensors.md#install-the-stack) first. use `--interface eno1` to pick a different device

**do i have to download everything every time?** nope. first setup fetches the pinned Docker images and rules. the host keeps them across restarts and upgrades with the same pins. [make one offline kit](docs/sensors.md#one-download-for-several-servers) and reuse it on machines with the same architecture. the big third-party images stay out of Git

- **just AEGIS or already have sensors?** use `sudo ./scripts/install --core-only`. [check your journal settings](docs/sensors.md#use-existing-services)
- **want malware scanning?** [install ClamAV separately](docs/sensors.md#add-clamav-separately)
- **already running?** [verify actual alerts](docs/sensors.md#verify-delivery) · [update rules](docs/sensors.md#updates-and-removal) · [manage multiple servers](docs/fleet.md)

host alerts show up as **local review**. they don't trigger an IP ban or spend tokens on their own. ask “check host” for a free local summary. for actual blocking, verify the CrowdSec decision and the bouncer independently

## security console

**yes theres dark mode**

look next to search. pick **Dark**, **Light** or **System**. on mobile tap the half-filled circle. the browser remembers your choice if local storage is available

run `./aegis-soc --version` if you're wondering which build you're on

![Dark console with severity trends and synthetic alerts grouped by origin](./docs/alerts-dark.png)

[Open the dark screenshot](./docs/alerts-dark.png) · [Open the light screenshot](./docs/alerts-explorer.png) · [Mobile view](./docs/alerts-mobile.png)

**still opening 8080 out of habit?** if you're coming from v0.5.0 or earlier, the console moved to `8088` so CrowdSec can keep its default local API port. your local overrides still win. check the allowlist and update the address Prometheus scrapes

run `./scripts/build.sh` then `./scripts/run.sh` and open [the dashboard on 8088](http://127.0.0.1:8088/). doing the test below? use [18080](http://127.0.0.1:18080/)

btw the screenshots use fake alerts. a fresh queue is supposed to be empty

- **Ask AEGIS** beside refresh opens [main chat](#can-i-just-ask-it-what-happened). sign in as an operator to see it
- **Alerts** starts with the last 24 hours. hit `/` and type an IP, a finding or an id like `#251`. on mobile swipe the navigation row sideways for more views
- **Breakdown** shows which origins and scenarios made up that spike. click a legend entry for an exact match, then switch to **Individual alerts** to see the order things happened in
- **Filters** lets you narrow it down by status, severity, source and decision. switching views clears those filters and your search but keeps the time window
- **Host findings**, **CrowdSec** and **SSH Journal** each show one source. expand **Host monitoring** to check what the last scan actually read. **Metrics** opens the Prometheus endpoint
- **Investigations** includes failed attempts. **Vigil cases** only shows alerts with a case reference in this queue
- **Export** gives you filtered JSON summaries. local messages, journal cursors and report text stay out. **source IPs are still in the export**

**why does the sidebar say 39 pending when i only see 2?**

the sidebar counts pending alerts across the latest 5,000 loaded events. the cards and chart count individual events after filtering. the queue can group a bunch of those into one row per IP or local finding category. try **All time** and **Reset filters** under **Alerts** if something looks missing

btw one alert can be both critical and pending. don’t add those cards together

the visible dashboard refreshes every 30 seconds with the detail panel closed

**why does the row say critical when the latest alert was medium?**

say a critical alert came in at 09:03 and a medium one at 09:07 from the same IP. the group keeps the highest severity and risk. the time and scenario come from the newest alert. one pending record keeps the group pending

so yeah that row can show 09:07 and critical together. open the timeline before assuming which event did what

### what am i looking at tho

click a row. check the timeline before you read the model's take on it

here's alert #251 with a simulated report. keep that number in mind when you look at the local check below

![AEGIS evidence, assessment and timeline panel](./docs/investigation.png)

[Open the investigation screenshot](./docs/investigation.png)

**where's the password?**

first start creates separate files in `data/events.json.access/`. open the one you need privately. use `viewer` to look around or `operator` to chat and open cases. metrics need a login too

keep the console off public proxies. [roles and password rotation](SECURITY.md)

**is this the stock dashboard?**

nope. we took ideas from [CrowdSec’s Alerts Explorer](https://docs.crowdsec.net/) and [Vigil’s findings workflow](https://github.com/Vigil-SOC/vigil). this one reads the AEGIS queue directly

the Go binary includes the whole UI. no separate dashboard service, JS build step, remote fonts or external analytics. Vigil only gets a case when an operator confirms it

## can i just ask it what happened

yeah. sign in as an operator and hit **Ask AEGIS** beside refresh. you don't even need an alert yet

> check whats happening

that runs a local check. zero tokens. you get the last hour of pending level 1 alerts, which one scored highest, when the SSH reader last ran and whether systemd sees CrowdSec, its firewall bouncer and ClamAV running. service results can be up to 15 seconds old

**unknown** means AEGIS couldn't verify it. and if CrowdSec says active, cool. still check your bouncer before assuming anything got blocked

![Ask AEGIS recommends reviewing alert 251 after checking recent activity without a model](./docs/operator-chat.png)

[Open the main chat screenshot](./docs/operator-chat.png)

see how it picked #251? that was the highest scoring pending alert in the last hour. the dashboard said “Chat disabled” because no model was configured. the local check still worked and used zero tokens

- **side question** keeps a separate draft and transcript. switch back to main and your half-written question is still there
- **security updates** reads the last maintenance snapshot. AEGIS checks the existing Ubuntu update notice, reboot marker and ClamAV daily file timestamp at startup and every six hours. other distros may show unknown. it doesn't install patches or scan files
- **threat news** shows up to three dated Microsoft Threat Intelligence headlines. set `"threat_feed": true` in your config and restart to opt in. someone writing about malware doesn't mean it's on your server

want a second opinion? tick **Ask model to explain this snapshot** for that question. it sends your question and a fresh summary. previous messages stay out of it. this always uses the routine allowance when sent, even if there's a critical alert. with an empty queue there's nowhere to save the reservation yet so you still get the local results

### can it decide what to check?

yeah. type a question in **main chat** or **side question** and click **Investigate with agent**. pressing Enter still uses **Send**, so you can check things locally without spending tokens

> check what's happening and compare it to the previous hour

in this example the model asked for recent alerts and monitoring status. after reading those results it asked for the previous hour too. look at the local observations above the reply. the SSH reader was off. even a perfect count of the queue can’t tell you what happened in a journal AEGIS never read

![Agent review with three local observations and a separate model answer](./docs/agent-review.png)

[Open the agent screenshot](./docs/agent-review.png) · simulated provider and synthetic alerts

the model chooses from six read-only checks. it can summarize host findings and coverage, look at pending alerts, compare two hours of pending counts, check monitoring and SSH collection, read service status or check cached maintenance notices. the counts exclude reviewed alerts. it can’t type commands into a shell, create VMs, probe for vulnerabilities, scan files or change firewall rules

you can ask a follow-up. the provider gets this question, the selected results and excerpts from up to two earlier successful agent exchanges in the same thread. **side question** keeps its own context. reload to clear both

a completed review takes **two or three routine requests**. you need a saved alert, a configured model that follows JSON instructions and at least two routine requests left. if the model asks for an unknown check or repeats one, AEGIS stops. you can also hit **Stop review**. requests already reserved still count

**what if i'm looking at one specific alert?**

open the alert and hit **Ask AEGIS** there. you can jump back to that conversation from main chat. “check what's happening” still runs the local host check

i'd start with “what made this score 80?” then “what do i still need to check myself?”

**Overview** has the local rule and saved report. the console checks progress every four seconds so you might miss a quick step. the status bar shows the last scan, matching source groups and how many routine requests you have left

watching that update costs zero tokens

[pick a provider](#choose-a-model-provider) first. check the host and model shown in chat before you send anything

**use a test queue the first time.** the service scans on startup. if you give it a real queue full of eligible alerts it can start making requests immediately

![Two follow-up questions about a simulated incident](./docs/alert-chat.png)

[Open the chat screenshot](./docs/alert-chat.png) · this example uses a simulated local model. saved reports stay out of the prompt

**wait six requests a day for everyone?**

by default you get six routine model requests per UTC day. shared across the queue. if you use five and someone else uses one, welp

automatic assessments and follow-ups on [active high-risk alerts](#routine-and-high-risk-requests) have no daily cap in AEGIS. the console tells you which limit applies before you send

**uncapped can still get expensive.** set a spending limit with your provider if they offer one

alert chat sends your question, parts of up to two previous model exchanges and a summary of the alert. AEGIS leaves out the raw payload and source IP

if you paste your IP or a key into the question yourself, that's a different story. **DON’T PASTE SECRETS INTO CHAT**

reload and the chat clears from browser memory. the daily count stays in the queue. you can see what the worker did and read the model's explanation. replies are advice. private reasoning traces aren't displayed

## data flow

each service has its own config, credentials and storage. follow the arrows to see who gets what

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

**what if AEGIS goes down?**

CrowdSec can keep detecting and blocking while AEGIS is stopped. whether you get the notifications you missed depends on the sender

### send an alert to Vigil

you can skip Vigil entirely. i'd get a test alert into the dashboard and check SSH journal access first. [first start and upgrades](SECURITY.md#first-start-and-upgrades) covers that setup

if you're relying on blocking, keep CrowdSec and its remediation component running independently. AEGIS has no firewall enforcement of its own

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

sign in as **operator** and open a pending test alert. hit **Create restricted Vigil case**. cancel it once. did a case show up anyway? it shouldn't

now confirm it. check the case ID in Vigil as the intended reader. try an unrelated account too. that account shouldn't see it. a dashboard viewer can't submit cases

**what did i just send them?**

one `POST /api/v1/cases` with the alert number, UTC receipt time, risk score, priority, reader ID and fixed case text. zero model calls

the finding list is empty on purpose. alert 42 in AEGIS and finding 42 in Vigil could be completely unrelated. the IP, raw messages, chat and model report stay out of that request

AEGIS remembers the case ID. comments and status changes stay in Vigil

**it says unconfirmed. should i hit it again?**

check Vigil first. search for the alert number and UTC time. check the readers too. if the sender can't see the case, try the intended reader before assuming it disappeared

a timeout, redirect, unexpected response or crash can leave a reservation behind. it survives a restart and blocks another submission. there's no automatic reconciliation. if you've verified the case really doesn't exist, create it manually in Vigil

got an explicit rejection instead? fix the config and reopen the alert. AEGIS won't retry it as a public case

## just give me the download

open [releases](https://github.com/perrccs/aegis-soc/releases) and grab the latest Linux archive for your machine plus `SHA256SUMS`. use `amd64` for `x86_64` or `arm64` for `aarch64`. check with `uname -m` if you're unsure

for example, in a fresh directory with just the amd64 download and its checksum file

```bash
sha256sum --ignore-missing -c SHA256SUMS &&
tar -xzf aegis-soc-v0.12.0-linux-amd64.tar.gz &&
./aegis-soc --version
```

check that the archive you downloaded says `OK`. want a temporary trial instead of a service? run `AEGIS_PROVIDER_DIR=off ./aegis-soc --config configs/aegis.json` as a regular user for local checks. open [the console](http://127.0.0.1:8088/) and use the operator password in `data/events.json.access/operator`

keep the same working directory across restarts. upgrading? back up your state first and extract into a fresh directory so you don't overwrite your config. check [upgrade instructions](SECURITY.md#first-start-and-upgrades) and [provider migration](docs/provider-migration.md)

for automatic startup follow [the installer steps](#ok-so-what-do-i-actually-need). for the full lab below use a git checkout. older downloads are for historical reference and may lack security fixes

## run locally

two terminals. four fake alerts. one flag. zero model calls

[there’s a bonus round](#one-more-thing-before-you-close-both-terminals) if you wanna see how an alert can get past authentication and still never show up

this uses a fresh queue and example IPs. it turns off the SSH reader and clears the model settings for this run. you don't need CrowdSec installed, a cloud account or a bunch of actual failed logins

you need Linux, Bash, Git, Go 1.26.12 or newer and curl

### 1. build it

```bash
git clone https://github.com/perrccs/aegis-soc.git
cd aegis-soc
go version
./scripts/build.sh
```

already cloned it? just run the build script from the repo. it writes `./aegis-soc`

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

got four `202`s? good. that means all four made it into the queue

now look at the last two rows

| ID | Scenario | Risk | Decision | Why |
| --- | --- | ---: | --- | --- |
| 0 | login-anomaly | 60 | `below_threshold` | One high alert |
| 1 | login-anomaly | 60 | `below_threshold` | A repeated label adds no evidence |
| 2 | session-change | 80 | `flagged` | A second scenario appears for the same IP |
| 3 | session-change | 80 | `cooldown` | The evidence remains visible while repeat escalation is suppressed |

**wait they both scored 80 so why did only one get flagged**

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

**what if CrowdSec says it sent something and i can't find it anywhere**

let's make that happen on purpose. same temporary queue as above. no real logins and no model calls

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

<details>
<summary><strong>ok what should i get</strong></summary>

| result | how far it got |
| --- | --- |
| `401` | stopped at authentication. the receiver never needed to look at the scenario |
| `400` | the token worked. the JSON was valid too. the receiver expected an object and got a list |
| `202` | accepted and saved. now you have something to look up |

if you ran the four-alert demo once, the new event is **ID 4**. the two rejected requests didn't take an ID. see `lab/delivery`, risk `40` and `below_threshold`? that's a successful delivery

**two requests authenticated. where did the second alert go?**

because the [audit log](SECURITY.md#isolation-and-audit) records authentication before the body gets checked. if you only looked at the auth entries you'd think both made it through

one more check. run `./scripts/run.sh --config "$lab/config.json" show 2` again. the old review should still be there even though the counters started over

</details>

stop terminal A with Ctrl+C when you're done. the temporary directory still has the test credentials. keep it private and clean up that specific lab directory when you're finished with the records

## back to that sixth login

say the last scan finished at 09:00. four minutes go by between the first failure and the successful login. when would you actually hear about it?

with the default 15-minute timer it could look like this. the timer starts when the service does

| Time | Observation | What AEGIS can infer |
| --- | --- | --- |
| 09:00 | A scan finishes with no pending findings | Nothing requires a request |
| 09:03–09:06 | Five SSH authentications fail from the same source | A burst of failures is worth recording |
| 09:07 | An SSH authentication succeeds from that IP | The sequence warrants closer attention |
| 09:15 | The next scan reads the sequence | One critical SSH event can enter the queue at risk 90 |
| 09:15 | The worker evaluates the event | A configured provider, eligible mode and available cooldown can permit one assessment |
| 09:30 | The journal window overlaps the previous check | The stored journal cursor prevents saving the same evidence again |

if all six messages are there when the reader checks, you can get one critical event. if it already saved the failures on an earlier pass, the later success can show up separately. keep both rows in view

### so did someone get in

1. **which account got in?** check the original journal privately. the AEGIS summary leaves the username out
2. **were they supposed to be there?** check the maintenance window and ask the account owner
3. **who else uses that IP?** think office gateways and shared VPNs
4. **what happened after login?** check the host's session and audit records before deciding what needs containment

someone authenticated. whether it was the person who failed five times is still an open question

AEGIS groups these messages by IP. two people behind the same VPN can look like one source. check the accounts before you call it a compromise

### same alert. two completely different mornings

**09:16** you open the dashboard. risk 90. five failures and a success

**09:17** you check the journal on the host. the failures were for an old service account. the successful login used a different account. both came through the office VPN

**09:19** you confirm the successful login with the person doing maintenance. the failed logins line up with a scheduled task still using an old config

ok. so you can explain the login. you still have a broken task to fix. i'd record how i verified both and check that the failures actually stop after the fix

now change one detail

**09:19** the person who owns the account says “i haven't logged in today”

same IP. same score. very different next step

i'd keep the alert pending, preserve the original logs and check which account, key or authentication method opened the session. then look for what that session did. if nobody can account for it, follow your incident response process. if you're using Vigil, [open a restricted case](#send-an-alert-to-vigil) and check who can see it

the dashboard can look identical in both examples. the conversation with the account owner happened outside AEGIS

**why even bother with the model then**

here’s what i'd actually ask it

> give me two explanations that fit these facts. what would i need to check to tell them apart?

and then

> which parts of your answer are guesses?

if it tells me the same person failed five times and then got in, i'm going back to the journal. the summary it saw doesn't establish that

### how long was i waiting for that alert

the login in the example succeeded at 09:07. the next journal read was at 09:15. that's eight minutes before the reader even saw it

change the scan interval and you change that wait. you also change how often you're asking the host to read the journal. a faster timer won't fix a service account that can't see SSH entries

CrowdSec notifications come in separately. if the webhook accepts an alert at 09:07, AEGIS can save and score it right then. the model worker still has its own checks

## how scoring works

### what actually makes it into the review queue

| Input | Stored outcome | Review queue |
| --- | --- | --- |
| Allowlisted webhook source | Level 0, `recorded` | No |
| `info` or `low` webhook | Level 0, `recorded` | No |
| `medium`, `high` or `critical` webhook from another IP | Level 1, `pending` | Yes |
| Allowlisted SSH source | Skipped by the journal reader | No |
| Matching SSH pattern from another IP | Level 1, `pending` | Yes |

the sample only allowlists `127.0.0.1`. check your own overrides. AEGIS compares individual IPs and normalizes IPv4-mapped IPv6 addresses. CIDR ranges won't work here. changing this list won't change CrowdSec's decisions

### why are there three different timers

| Default | Question | Behavior |
| --- | --- | --- |
| 10 minutes | Are these alerts related? | Compare different scenario labels from the same IP when a new event arrives. |
| 15 minutes | What deserves another look? | Run enabled host and SSH checks, group pending IP events, then consider eligible events for assessment. The first check runs at startup. |
| 1 hour | Have we already acted on this source? | Suppress repeat flags and independently limit live investigations for the same IP. |

medium starts at **40**, high at **60** and critical at **90**

take two different scenarios from the same IP inside the correlation window. if either is high or critical, the new event gets 80. if the new one is critical it gets 100

**does changing the message count?** nope. the scenario name has to change. capitalizing it differently doesn't count either

**so if it goes critical during cooldown do i still see it?**

yeah. the default threshold is 80. a critical alert can get a fresh local flag even if a high alert just got one

say a high alert got a model call at 09:00. two seconds later the same IP goes critical. does it really have to wait an hour?

nope. that first critical escalation can get its own assessment. the worker still waits for the global request interval (10 seconds by default) and checks eligibility again. another critical alert from that IP stays on cooldown. a failed attempt still counts

### it showed up in the scan so why didnt the model run

the scanner groups pending network and SSH events by IP. host events stay separate. it looks back one hour or one scan interval, whichever is longer. any one of these is enough for a finding

- At least one critical alert.
- A high alert and at least two distinct scenarios.
- At least three events covering two or more scenarios.

take three medium alerts across two scenarios over 45 minutes. i'd wanna see those together. i wouldn't wanna spend tokens on them just because there were three

the scan points out the pattern. each alert keeps its original score

btw the scan logs the **latest event ID** for that IP. in the demo that's ID 3. ID 2 got the flag. look one row back before you assume the numbers are wrong

## connect CrowdSec

send **one JSON object per POST** to `http://127.0.0.1:9001/webhooks/crowdsec`. keep it at or below 64 KiB

one object. even an array with one alert in it will get a `400`

```json
{
  "scenario": "example-authentication-alert",
  "source_ip": "192.0.2.10",
  "severity": "medium",
  "message": "Optional local context"
}
```

| Field | Contract |
| --- | --- |
| `scenario` | Required nonempty string. Use a stable label rather than a unique ID per delivery. |
| `source_ip` | Required plain IPv4 or IPv6 address. Omit ports, zone suffixes and CIDR masks. |
| `severity` | Required. Accepts `info`, `low`, `medium`, `high` and `critical`. Case and surrounding whitespace are normalized. |
| `message` | Optional string. Saved locally as `payload`. Avoid secrets. |
| `timestamp` | An optional string is accepted. AEGIS uses its own receipt time for correlation. |

### notification format

here’s the bit i'd check first if you keep getting a `400`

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

running CrowdSec in a container? `127.0.0.1` usually points back into that container. figure out which network namespace each process uses before changing listeners

> [!WARNING]
> put the separate webhook token in CrowdSec's protected config. **never put your model key here**. both AEGIS listeners require numeric loopback addresses. [signed delivery](SECURITY.md#crowdsec-notifications) needs a sender that can sign each request

## read the SSH journal

**the timer ran and the SSH tab is empty. am i good?**

maybe. check the last SSH read separately. a quiet server and a service that can't read the journal can look pretty similar. check the journal directly if the read failed, entries were unreadable or you hit the entry limit

run this as the account that runs AEGIS. your own account might have access the service doesn't. these are the three process names the default reader checks

```bash
journalctl --no-pager -n 5 _COMM=sshd _COMM=sshd-session _COMM=sshd-auth
```

keep that output on the host. it can include usernames and network details. expected to see logins and got nothing? check journal access as the service user and make sure you're querying the right service names

- **what counts?** standard English OpenSSH failures and successes for password, public-key and keyboard-interactive PAM authentication
- **how far back?** 30 minutes or two scan intervals, whichever is longer. up to 5,000 recent entries per read
- **why didn't it save the same burst twice?** AEGIS stores the journal cursor of the last piece of evidence. a later burst with a new cursor can produce a new event
- **what can it miss?** long outages, heavy traffic, localized messages or a different logging format can leave gaps. it only reads the configured SSH sources

no readable systemd journal on this host? set both `scan_ssh_journal` and `scan_host_journal` to `false`. the CrowdSec receiver and pending checks still run

## choose a model provider

**what if my provider isn't listed here?**

check the API it uses. if it speaks one of these formats you can use it for chat and automatic reviews. pick one profile per process

the sample starts with no model, endpoint or key. local monitoring works either way

| API format | `protocol` | Example `base-url` | Authentication |
| --- | --- | --- | --- |
| Chat Completions | `openai` | `https://api.openai.com/v1` | Bearer token |
| OpenRouter | `openai` | `https://openrouter.ai/api/v1` | Bearer token |
| Groq | `openai` | `https://api.groq.com/openai/v1` | Bearer token |
| Responses | `responses` | `https://api.openai.com/v1` | Bearer token |
| Azure OpenAI v1 Chat Completions | `azure` | `https://RESOURCE.openai.azure.com/openai/v1` | `api-key` |
| Anthropic Messages | `anthropic` | `https://api.anthropic.com/v1` | `x-api-key` |
| Gemini generateContent | `gemini` | `https://generativelanguage.googleapis.com/v1beta` | `x-goog-api-key` |
| Local Chat Completions | `local` | `http://127.0.0.1:1234/v1` | None |
| Native Ollama | `ollama` | `http://127.0.0.1:11434/api` | None |

**how much of the URL do i paste?**

stop at the base URL in the table. AEGIS adds `/chat/completions`, `/responses`, `/messages`, `/models/{model}:generateContent` or `/chat` for you

for Gemini give it the bare model ID without `models/`. on Azure use your resource hostname and the deployment name

**but the model works in my other app**

check which endpoint that app uses. even two models from the same company can need different requests. AEGIS needs system instructions, non-streaming text and support for the output limit. Chat Completions sends `max_tokens`

different payload, signed auth or a required query string? use a trusted gateway that speaks one of the supported formats. AEGIS won't silently send the same alert to another provider if the first one fails

[Credential safety](SECURITY.md#model-credentials) · [Migrating existing installations](docs/provider-migration.md)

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

switching services? change the directory name, protocol and base URL together. use an absolute path outside the checkout. the service account owns the directory (`0700`) and all four files (`0600`)

the server at that address gets the key. HTTPS checks the connection to that hostname. you still need to trust whoever runs it

### use a local model

got a model installed locally already? start the server on the same host. here's the one-time setup for Ollama on its default port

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

reload the dashboard after restarting. open **Ask AEGIS**. is that the host and model you expected? a tab from before the restart can't send your old conversation

saved reports stay available locally and out of chat prompts. switching profiles keeps the queue's routine count and previous reservations

want to turn it off? restart with `AEGIS_PROVIDER_DIR=off`. local scans keep running. you can also pause requests with `offline` resource mode while keeping the profile loaded

## when the model gets a request

getting a webhook doesn't start a model call. AEGIS saves the event and replies to the sender

the scheduled check decides what qualifies for automatic review. chat runs when you hit **Send**

### choose a mode

| Goal | Configuration | Result |
| --- | --- | --- |
| Run locally | `AEGIS_PROVIDER_DIR=off` | Local scores, flags and scheduled checks |
| Estimate demand | `ai_activation.shadow_mode` set to `true` | Simulated reservations and `would_activate` decisions |
| Request assessments | Provider configured, activation enabled, shadow off and `normal` or `economy` resource mode | Eligible pending events can reach the configured endpoint |
| Pause model traffic | `resource_mode` set to `offline` or `critical` | Keep local collection and scans running |
| Disable arrival scoring | `ai_activation.enabled` set to `false` | Manual queue and periodic local checks remain available |

**do i need shadow mode?** nope. it's there if you wanna estimate demand. it simulates a decision when the alert arrives. a live scan checks again later, so pending status, cooldown and eligibility might have changed by then

### handling alert bursts

say the model takes forever to reply. does that slow down the SSH checks too?

the scanner runs separately, so SSH reads and local correlation can keep going. check the last local scan time on the dashboard even while the model is busy

high-risk pending events go first. the worker reserves one automatic assessment at a time. by default there's at least ten seconds between reservations, even after restarting with the same queue

**automatic assessment queued** means it'll look again after the delay. a higher score can move ahead. if an alert gets too old for automatic review, you can still look at it locally

**one scenario keeps eating my budget. can i mute it without affecting the other alerts?**

put its exact name in `ai_activation.manual_only_scenarios`. the default list is empty. try `["lab/notification"]` for a noncritical CrowdSec scenario with that name. matching ignores case

you still see the evidence and you can still ask about it. it can also help another event reach the threshold. critical alerts and SSH findings keep their normal rules

### ok walk me through one request

1. take the highest risk recent pending alerts first. handle one request at a time
2. check that the event is `flagged`, came from CrowdSec or the SSH reader and still passes the current allowlist
3. check **both** the configured threshold and the hard floor of 80. setting the local threshold to 60 won't send a 60 to the model
4. skip manual-only scenarios. check for an earlier attempt, the per-IP cooldown and the minimum interval across sources
5. save the reservation **before** sending the summary. can't save it? no request
6. save a successful reply under `investigation.report`. the event stays pending until a person reviews it

### routine and high-risk requests

| Request | AEGIS daily limit |
| --- | --- |
| Routine chat across the entire queue | Six attempts, reset at midnight UTC |
| Investigate with agent | Two or three routine attempts per completed review, even during a high-risk incident |
| Chat about a qualifying high-risk event | Uncapped while eligible |
| Automatic high-risk assessments | Uncapped across incidents, one attempt per event with a per-IP cooldown |

**can i just open an old critical alert and get unlimited chat?**

nope. the exception only applies to the alert you selected. it has to be a pending, flagged level 1 event from CrowdSec or the SSH journal. the score needs to hit both 80 and your configured threshold. the source still has to pass policy and the event has to be recent enough for the scan, normally within the last hour

mark it reviewed and the exception ends. other alerts still have their own eligibility checks

routine attempts count even if the provider errors out. restarting with the same queue keeps the count. upgrading from the old token accounting to v0.3.0 starts a fresh counter

the client asks for at most 512 output tokens per request. shadow mode has its own token budget

**there's no daily spending cap for live high-risk requests in AEGIS.** only give trusted users and senders access to the dashboard and webhook

**ok so does it keep retrying if the provider dies?**

no. a failed or interrupted attempt keeps its reservation. AEGIS won't automatically retry the same event. three consecutive client failures pause requests for 30 minutes

that pause lives in memory. reservations live in the queue and survive a restart. switching files or restoring an older snapshot can lose that history

## what leaves the machine

with Vigil settings and model credentials unset and no profile selected, AEGIS processes alerts locally. CrowdSec handles its own upstream connections

the optional threat feed makes an HTTPS request to Microsoft at startup and every six hours in normal or economy mode. Microsoft sees the connection IP. the feed respects `HTTPS_PROXY` and `NO_PROXY`. no alerts or chat go with it. it’s off by default

turning off inference **doesn't disable Vigil**. an operator can still send a [restricted case](#send-an-alert-to-vigil) if it's configured

here's roughly what the model gets for that sixth login. the automatic summary uses a fixed set of fields

> SSH authentication failures followed by successful authentication. Severity critical. Risk 90/100. One pending event from this source. Multiple scenarios false.

| Included in the assessment prompt | Retained locally or omitted from the prompt |
| --- | --- |
| Generic event category | Raw webhook messages and SSH journal lines |
| Severity and risk | Source IPs and hostnames |
| Count of pending events from this IP | Usernames and exact scenario labels |
| Whether scenarios differ | Queue file, local event IDs and journal cursors |

the endpoint gets the model name and normal connection metadata. a remote service also gets its dedicated credential. keep it in a private file outside Git and shell history

**what if the model tells it to run something?**

nothing happens. the report is text. AEGIS can't run commands from it, change your firewall or forward that report to Vigil

check the full local record before sharing it. there's usually more in there than the model saw

## configure a real host

leave the sample in Git. put your own settings in the ignored local file. the first command keeps your existing copy if you already have one

```bash
test -e configs/aegis.local.json || cp configs/aegis.json configs/aegis.local.json
chmod 600 configs/aegis.local.json
```

**i changed the JSON and literally nothing happened**

check which one you changed. an explicit `--config` wins. otherwise the runner looks for `configs/aegis.local.json` first and uses [the sample](configs/aegis.json) if that file is missing

it loads one file over the built-in defaults. it doesn't merge the two JSON files. the model and key live in a separate profile

| Setting | Sample value | What to verify |
| --- | --- | --- |
| `listen_addr` | `127.0.0.1:8088` | Can your local metrics collector reach it? |
| `crowdsec_webhook_addr` | `127.0.0.1:9001` | Does the notification target use this host and port? |
| `require_existing_state` | `false` | Set to true after initial setup to require the queue, audit log and credentials. |
| `queue_path` | `data/events.json` | Is the parent directory private, writable and on persistent storage? |
| `scan_interval` | `15m` | How long can you wait for journal findings? Minimum accepted interval is one second. |
| `scan_host_journal` | `true` | Check journal access for host and external reports. |
| `file_integrity` | `true` | Verify the first baseline and protect the queue’s `.host-state` file. |
| `tcp_pressure` | `true` | Verify access to the intended network namespace and procfs. |
| `scan_ssh_journal` | `true` | Can this service account see SSH authentication records? |
| `resource_mode` | `normal` | Should live requests be allowed on this machine? |
| `ai_activation.minimum_risk_score` | `80` | Which events should receive an immediate flag? |
| `ai_activation.correlation_window` | `10m` | How far apart can two related labels arrive? |
| `ai_activation.duplicate_cooldown` | `1h` | When can one IP qualify again? |
| `ai_activation.automatic_min_interval` | `10s` | Minimum spacing between automatic reservations. Minimum value is one second. |
| `ai_activation.manual_only_scenarios` | `[]` | Exact CrowdSec names for local review of noncritical alerts. |
| `ai_activation.daily_request_limit` | `6` | Routine chat attempts per UTC day. |
| `ai_activation.daily_token_budget` | `20000` | Token estimate for shadow mode only. |
| `token_budget_per_incident` | `5000` | This setting belongs at the top level of the JSON file. |

restart after editing. the runner switches to the repo root, so relative queue paths start there. launching the binary directly from a service manager? set the working directory or use absolute paths. check model access before enabling inference

## review alerts locally

use the same `--config` as the running service for every command. otherwise you can end up looking at a completely different queue

| Command | What it does | While running? |
| --- | --- | --- |
| `./scripts/run.sh pending` | Show up to 20 pending alerts, oldest first | Yes |
| `./scripts/run.sh pending 50` | Adjust the display limit from 1 to 1,000 | Yes |
| `./scripts/run.sh show 2` | Print the complete event, including any assessment | Yes |
| `./scripts/run.sh review 2` | Mark a pending event reviewed and update its timestamp | Stop the writer first |

### how is it pending and complete at the same time

the model finished. you haven't reviewed it yet. both can be true

here's what `pending`, `flagged` and `complete` mean on the same alert

| Field | Question | Example |
| --- | --- | --- |
| `status` | Has a person finished reviewing the event? | `pending` |
| `ai_decision` | What did the arrival policy decide? | `flagged` |
| `investigation.state` | What happened to the provider request? | `complete` |
| `investigation.report` | What assessment came back? | Text for a human reviewer |

no investigation on the record? no saved attempt for that event

`reserved` could mean it's still running or the service stopped before it saved the result. `failed` means you still have the evidence to review yourself

### why do i have to stop it just to review an alert

you can read the latest saved snapshot while AEGIS runs. marking an alert reviewed writes to it

the service keeps its own copy in memory and holds an exclusive writer lock in a sibling `.lock` file. if another process edited the snapshot, the service could overwrite that change on its next save

pause upstream notifications where possible. stop AEGIS, review the right IDs, restart it and check delivery. leave the lock file alone. Linux releases the lock when the writer exits

reviewing a row keeps the history. it won't free up disk space

## service health

the dashboard loads. cool. when did the scanner last finish?

check both endpoints with a viewer account on the console listener. these commands prompt for the password so it stays out of shell history

```bash
curl -u viewer --max-time 5 --fail-with-body http://127.0.0.1:8088/-/healthy
curl -u viewer --max-time 5 --fail-with-body http://127.0.0.1:8088/-/ready
```

| Check | Expected response | What to do if it fails |
| --- | --- | --- |
| `/-/healthy` | HTTP 200 and `ok` | Check the process, listener and credentials. |
| `/-/ready` | HTTP 200 with `{"ready":true,"problems":[]}` | Read the HTTP 503 response and follow the [recovery guide](RECOMMENDATIONS.md#readiness-failures). |
| Either endpoint without credentials | HTTP 401 | Use a local viewer credential. |

readiness looks for a completed local scan within two scan intervals or 30 seconds, whichever is longer. it checks for journal errors, unexpected queue or audit changes and unresolved write failures too

**so can i ignore the other warnings if ready says 200?**

no. empty reads and hitting the journal entry limit are separate coverage warnings. the readiness check doesn't write files, send a test alert, call your provider or check the firewall

i'd still want to see one known alert travel all the way from the sender to the dashboard. then i'd verify the decision on the CrowdSec side

## service metrics

on a normal install you can get the counters here

```bash
curl -u viewer -fsS http://127.0.0.1:8088/metrics | grep '^aegis_'
```

counters appear on first use and reset on restart. compare the same time window. a missing counter in a fresh process can just mean that thing hasn't happened yet

| Counter | What it tells you |
| --- | --- |
| `aegis_alerts_total` | Webhook events saved successfully |
| `aegis_escalations_total` | Webhook events routed to level 1 |
| `aegis_ai_flagged_total` | Webhook events flagged by the live-mode arrival policy |
| `aegis_ai_cooldown_total` | Webhook escalations suppressed by the local cooldown |
| `aegis_queue_errors_total` | Webhook writes that failed |
| `aegis_scans_total` | Periodic checks that reached the local findings stage |
| `aegis_scan_findings_total` | Findings logged for a new or changed source group |
| `aegis_journal_findings_total` | SSH findings saved from the journal |
| `aegis_journal_incomplete_total` | Reads with unreadable entries or at the 5,000-entry limit |
| `aegis_host_findings_total` | New host findings stored |
| `aegis_host_critical_total` | Critical host findings stored |
| `aegis_host_coverage_warnings_total` | Host scans with gaps or no visible journal entries when enabled |
| `aegis_journal_errors_total` | Journal collection or storage errors |
| `aegis_automatic_deferred_total` | Times the worker paused for request spacing. One event may cause multiple pauses. |
| `aegis_model_requests_total` | Automatic and manual attempts across providers |
| `aegis_chat_requests_total` | Manual attempts included in the model total |
| `aegis_model_errors_total` | Failed assessment calls |

**are the tokens even doing anything useful?**

check how many requests went out this week. then open a few reports and ask “would i have done anything differently without this?”

metrics can answer the first question. you have to read the cases for the second. counting escalations alone won't tell you what you spent

## capacity planning

check the box on a normal day. run the same commands again when alerts are coming in fast

```bash
free -h
vmstat 1 5
ps -C aegis-soc -o pid,pcpu,rss,etime
du -h data/events.json
df -h data
```

start with the receiver and local checks. watch available memory, the later swap-in and swap-out samples, process RSS and free disk space. add heavier services one at a time or you'll be guessing which one changed things

### queue growth

**no model calls and it's still getting slower?**

check the queue size. AEGIS keeps every event in memory and writes a replacement snapshot on each change. even if you ask the CLI for ten rows it still loads the file

- leave space for the current file, a replacement and whatever comes in next
- one writer per file. keep private backups outside Git
- plan downtime before rewriting the snapshot gets painfully slow
- archiving? keep unresolved events and recent reservations. a fresh file starts over on IDs and spending history
- follow the [queue maintenance guide](RECOMMENDATIONS.md#protect-the-queue) for backup and restoration steps.

nothing expires automatically. if you move storage later, keep the review status, journal cursors, reservations and case references with the events

## when something looks wrong

<details>
<summary><strong>why am i getting 400, 405 or 413?</strong></summary>

check the method and the body that actually went over the wire. POST one object with all three required fields. keep it within 64 KiB. check for extra brackets if you copied the CrowdSec template

got a `500`? look at the queue. check free space and directory permissions

</details>

<details>
<summary><strong>critical alert. where’s the report?</strong></summary>

start with `show ID`. still pending? flagged? already reserved? recent enough for the next scan?

then check the provider profile, shadow mode, resource mode, model access, cooldown and provider quota. a high score alone doesn't guarantee a request

</details>

<details>
<summary><strong>scans keep going up but SSH is empty?</strong></summary>

the timer can run with the reader disabled or failing. check the journal error counter and service logs. test permissions as the service account

even a successful read of four failures falls short of the five-failure rule. use the synthetic tests in the repo. don't generate real failed logins to test this

</details>

<details>
<summary><strong>i stopped it. why is the queue still in use?</strong></summary>

check for another AEGIS process using the same config. if you just stopped it, check whether the service manager started it again

**DON’T DELETE THE LOCK FILE.** a second writer could lock a new file while the first still holds the old one. then both think they can write

</details>

<details>
<summary><strong>something’s already on port 9001. now what?</strong></summary>

run `ss -ltn` to see what's listening. change `crowdsec_webhook_addr` to a free loopback port in your local JSON and update the sender too

`listen_addr` moves the dashboard and metrics. easy one to mix up

</details>

## where is all this in the code

pick one alert and follow it through these files

| Stop | Source | Question to ask |
| --- | --- | --- |
| 1 | [Entry point](cmd/integration/main.go) | Which config, lock and listeners are active? |
| 2 | [Webhook](internal/ingestion/ingestion.go) and [SSH reader](internal/scheduler/journal.go) | Which inputs become events? |
| 3 | [Policy](internal/policy/policy.go) | Is the source eligible for escalation? |
| 4 | [Scheduler](internal/scheduler/scheduler.go) | Why did this event receive its score? |
| 5 | [Queue](internal/queue/queue.go) | What happens when a snapshot write fails? |
| 6 | [Periodic scanner](internal/scheduler/scan.go) | Which patterns deserve a local finding? |
| 7 | [Investigation worker](internal/scheduler/investigate.go) and [reservations](internal/queue/investigation.go) | Can a paid attempt proceed? |
| 8 | [Model client](internal/provider/client.go) | What is sent, bounded and validated? |
| 9 | [Review CLI](cmd/integration/review.go) | How does an operator see the result? |

### did you actually test it

yeah. [here’s what ran and what still needs checking on your server](docs/verification.md)

to run the checks yourself, use Linux with Go and a C compiler for the race detector. the [live worker tests](internal/scheduler/live_test.go) use synthetic authentication messages and an in-process HTTP server. no paid credentials needed

```bash
./scripts/check.sh
```

## can i reuse this

yeah. original AEGIS code is MIT. keep the [copyright and license](LICENSE) with it

shipping a binary? run `./scripts/package.sh` on Linux. the archive in `dist/` includes the Go license and the [third-party notices](THIRD-PARTY-LICENSES.md)

CrowdSec and Vigil run separately. the offline sensor cache has its own rules for redistribution. keep it out of public releases
