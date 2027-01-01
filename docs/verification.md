# verification and rollout

a green check on GitHub is nice. did a real alert make it from your server to the dashboard tho? that's the bit i'd check before trusting it

## sensor checks

the [sensor workflow](../.github/workflows/sensors.yml) validates pinned Falco and Suricata rules on Linux amd64, checks the exported archive, loads it into Docker and replays a synthetic packet with a test rule and networking disabled. Go tests cover journal classification and configuration defaults. we also stop a test container and check that the watchdog notices. you'll still need to [check your host](sensors.md#verify-delivery) for live eBPF, interface capture, journal access, what happens after a reboot and arm64 deployment.

## current adapter tests

the Go suite uses local HTTP and TLS fixtures for Chat Completions, Responses, Azure v1, Anthropic Messages, Gemini generateContent and Ollama. it checks operation paths, key placement, local requests without authentication, response parsing and filtering of structured reasoning fields. these tests can't establish that a particular hosted model is available to your account

## v0.9.0 provider checks

the Linux build passed Go vet, race-enabled tests and the README local lab. TLS test servers checked request paths, payloads, authentication headers and response parsing. tests also covered unsafe profile files, mixed credentials, oversized replies, redirects and stale browser sessions

a Chromium operator submitted a question through the built dashboard to a loopback test server. the request omitted authentication headers, source IP and raw alert content. the reply appeared in chat. browser checks also exercised viewer restrictions, webhook replay protection, readiness recovery and a test Vigil endpoint. no paid model, production key or live third-party inference endpoint was used. the full upstream integration results below are from v0.8.0

## integration environment

ALYA v0.8.0 was tested with synthetic alerts on Linux. the integration test ran the official CrowdSec v1.8.3 Linux release, the ALYA binary and the [Vigil API at 9148923](https://github.com/Vigil-SOC/vigil/tree/9148923fbed6232ee4f02cf0266e8a356ac3431d). Vigil used a fresh PostgreSQL 16 database migrated with its own upgrade command, its application database role and Redis. the test used separate credentials for the submitting account, intended reader and unrelated user

## v0.8.0 end-to-end and restart tests

the CrowdSec local API returned 201 for a synthetic IP alert. its HTTP plugin delivered the notification to ALYA. an authenticated Chromium operator opened a restricted Vigil case. the intended reader received 200 and the sender and unrelated account each received 404. the case contained no source IP. after restart with `require_existing_state` enabled, the link remained visible and the Vigil log still contained one successful creation. Vigil reported no default SLA

with the service stopped, the test removed each of the seven state components separately. startup failed without recreating any missing component. the strict setting also prevented writes to an absent data path. ALYA saw no recent SSH records in this VM. production log parsing, live model inference and firewall enforcement were outside this test

## v0.7.0 monitoring checks

the browser test moved a disposable queue while the service was running. liveness returned 200, readiness returned 503 and the console displayed a storage warning. restoring the unchanged file before another write restored readiness and cleared the warning. unauthenticated probes returned 401. separate tests verified stale scans, journal failures, detached audit logs and refusal to overwrite an externally replaced queue

the design follows the separate liveness and readiness checks in [Prometheus](https://github.com/prometheus/prometheus/blob/main/web/web.go) and [Kubernetes](https://github.com/kubernetes/kubernetes/blob/master/staging/src/k8s.io/apiserver/pkg/server/healthz/healthz.go). the checks use ALYA state and require no extra service

the local alert lab and Vigil request schema check passed

## v0.6.0 regression checks

a local HTTP test held an inference request open while the scanner completed another pass. the test also verified priority ordering, manual-only routing and processing of a deferred alert. a separate test reopened the same queue and verified that the next reservation respected the original interval

the browser check exercised sign-in, roles, webhook authentication, replay rejection and operator confirmation against a local test endpoint using Vigil’s request schema. the isolated README lab processed four alerts with zero model calls

## v0.5.2 retest

the updated binary passed a second test with the same CrowdSec and Vigil versions. CrowdSec accepted a synthetic machine alert (HTTP 201). the HTTP notification reached ALYA. a Chromium session signed in as the operator and opened a restricted case (HTTP 200). Vigil returned 200 to the reader and 404 to both other accounts. the case contained no test IP. the SSH reader reported no visible recent entries in this environment

the regression suite covers a busy webhook port with a pending high-risk alert, invalid configuration, unsafe queue permissions, duplicate IDs and incomplete journal reads. run `./scripts/check.sh` for formatting, vet, race tests and a local build

## v0.5.1 integration baseline

| check | result |
| --- | --- |
| CrowdSec plugin | the stock HTTP plugin delivered a synthetic alert through the [example template](../README.md#notification-format). |
| CrowdSec local API | a local machine authenticated, submitted a synthetic IP alert and received HTTP 201. a notification profile delivered it to ALYA. |
| ALYA | the dashboard showed the pending medium alert with risk 40. inference was disabled. |
| Vigil case creation | operator confirmation returned a case ID. the intended reader fetched the restricted case with HTTP 200. the alert IP was absent. |
| access control | Vigil returned HTTP 404 for both the submitting account and an unrelated account. both had general case permissions. |
| restart | reopening the same alert after restarting ALYA retained the link. the Vigil log showed one successful case creation. |
| interrupted submission | a submission while Vigil was unavailable stayed unconfirmed. ALYA retained the reservation to prevent automatic resubmission. |
| model service | the public model catalog listed the configured model. completion requests were tested with a local test server. paid inference and account access remain unverified. |

Vigil logged that the restricted case opened without a default SLA. verify ownership and deadlines inside Vigil if your process depends on them. the case ID confirms creation only

the test started at the CrowdSec local API with a synthetic alert. it did not exercise production log parsers, firewall enforcement, live SSH traffic, systemd service permissions, Vigil background investigations or provider billing. listener ports were isolated for testing. local configuration and service versions can change the outcome

## verify CrowdSec enforcement separately

on the CrowdSec host, inspect the service and the configured remediation component. the following commands are read-only. use the equivalent service name and commands for your installation

```bash
systemctl is-active crowdsec
cscli bouncers list
cscli decisions list
cscli metrics
```

check that the expected bouncer is enabled and polling recently. confirm the matching firewall or reverse proxy records in your own environment. an active decision alone doesn't establish that traffic was blocked. an empty list of decisions can be normal. keep independent administrative access available when testing enforcement

## before enabling live traffic

1. follow [first start and upgrades](../SECURITY.md#first-start-and-upgrades). start without model credentials. check that CrowdSec and ALYA use distinct local ports. the ALYA console defaults to 8088, the webhook to 9001 and CrowdSec's local API to 8080
2. configure [CrowdSec delivery](../README.md#connect-crowdsec) using the webhook credential. for CrowdSec v1.8.3, run the following from an account with access to the notification configuration

   ```bash
   cscli notifications test alya_local --alert '{"scenario":"lab/notification","source":{"ip":"192.0.2.96","scope":"Ip","value":"192.0.2.96"}}'
   ```

3. confirm the alert in the dashboard. the test command can exercise a plugin even when no profile references it. separately check that an alert matching the intended profile reaches ALYA. preserve existing remediation profiles
4. configure [Vigil](../README.md#send-an-alert-to-vigil). use a test reader and submit one synthetic pending alert as an operator. check the case ID, reader list and visibility from a second account. stop if an unrelated account can read the case
5. verify [journal access](../README.md#read-the-ssh-journal) as the actual service account. compare a known authentication event with local findings over a scan interval. an empty queue alone doesn't establish coverage
6. review pending alerts before enabling a [model profile](../SECURITY.md#model-credentials). use a separate test queue for the first question. confirm a reply and check provider usage. active high-risk requests have no daily application cap

keep credentials, production alert exports, host inventory and private network settings outside Git. use the ignored local JSON file for nonsecret deployment settings
