# Verification and rollout

## Sensor checks

The [sensor workflow](../.github/workflows/sensors.yml) validates pinned Falco and Suricata rules on Linux amd64, checks the exported archive, loads it into Docker and replays a synthetic packet with a test rule and networking disabled. Go tests cover journal classification and configuration defaults. These checks leave live eBPF, interface capture, actual journal access, reboot behavior and arm64 deployment for [host verification](sensors.md#verify-delivery).

## Current adapter tests

The Go suite uses local HTTP and TLS fixtures for Chat Completions, Responses, Azure v1, Anthropic Messages, Gemini generateContent and Ollama. It checks operation paths, key placement, local requests without authentication, response parsing and filtering of structured reasoning fields. These tests cannot establish that a particular hosted model is available to your account.

## v0.9.0 provider checks

The Linux build passed Go vet, race-enabled tests and the README local lab. TLS test servers checked request paths, payloads, authentication headers and response parsing. Tests also covered unsafe profile files, mixed credentials, oversized replies, redirects and stale browser sessions.

A Chromium operator submitted a question through the built dashboard to a loopback test server. The request omitted authentication headers, source IP and raw alert content. The reply appeared in chat. Browser checks also exercised viewer restrictions, webhook replay protection, readiness recovery and a test Vigil endpoint. No paid model, production key or live third-party inference endpoint was used. The full upstream integration results below are from v0.8.0.

## Integration environment

AEGIS v0.8.0 was tested with synthetic alerts on Linux. The integration test ran the official CrowdSec v1.8.3 Linux release, the AEGIS binary and the [Vigil API at 9148923](https://github.com/Vigil-SOC/vigil/tree/9148923fbed6232ee4f02cf0266e8a356ac3431d). Vigil used a fresh PostgreSQL 16 database migrated with its own upgrade command, its application database role and Redis. The test used separate credentials for the submitting account, intended reader and unrelated user.

## v0.8.0 end-to-end and restart tests

The CrowdSec local API returned 201 for a synthetic IP alert. Its HTTP plugin delivered the notification to AEGIS. An authenticated Chromium operator opened a restricted Vigil case. The intended reader received 200 and the sender and unrelated account each received 404. The case contained no source IP. After restart with `require_existing_state` enabled, the link remained visible and the Vigil log still contained one successful creation. Vigil reported no default SLA.

With the service stopped, the test removed each of the seven state components separately. Startup failed without recreating any missing component. The strict setting also prevented writes to an absent data path. AEGIS saw no recent SSH records in this VM. Production log parsing, live model inference and firewall enforcement were outside this test.

## v0.7.0 monitoring checks

The browser test moved a disposable queue while the service was running. Liveness returned 200, readiness returned 503 and the console displayed a storage warning. Restoring the unchanged file before another write restored readiness and cleared the warning. Unauthenticated probes returned 401. Separate tests verified stale scans, journal failures, detached audit logs and refusal to overwrite an externally replaced queue.

The design follows the separate liveness and readiness checks in [Prometheus](https://github.com/prometheus/prometheus/blob/main/web/web.go) and [Kubernetes](https://github.com/kubernetes/kubernetes/blob/master/staging/src/k8s.io/apiserver/pkg/server/healthz/healthz.go). The checks use AEGIS state and require no extra service.

The local alert lab and Vigil request schema check passed.

## v0.6.0 regression checks

A local HTTP test held an inference request open while the scanner completed another pass. The test also verified priority ordering, manual-only routing and processing of a deferred alert. A separate test reopened the same queue and verified that the next reservation respected the original interval.

The browser check exercised sign-in, roles, webhook authentication, replay rejection and operator confirmation against a local test endpoint using Vigil’s request schema. The isolated README lab processed four alerts with zero model calls.

## v0.5.2 retest

The updated binary passed a second test with the same CrowdSec and Vigil versions. CrowdSec accepted a synthetic machine alert (HTTP 201). The HTTP notification reached AEGIS. A Chromium session signed in as the operator and opened a restricted case (HTTP 200). Vigil returned 200 to the reader and 404 to both other accounts. The case contained no test IP. The SSH reader reported no visible recent entries in this environment.

The regression suite covers a busy webhook port with a pending high-risk alert, invalid configuration, unsafe queue permissions, duplicate IDs and incomplete journal reads. Run `./scripts/check.sh` for formatting, vet, race tests and a local build.

## v0.5.1 integration baseline

| Check | Result |
| --- | --- |
| CrowdSec plugin | The stock HTTP plugin delivered a synthetic alert through the [example template](../README.md#notification-format). |
| CrowdSec local API | A local machine authenticated, submitted a synthetic IP alert and received HTTP 201. A notification profile delivered it to AEGIS. |
| AEGIS | The dashboard showed the pending medium alert with risk 40. Inference was disabled. |
| Vigil case creation | Operator confirmation returned a case ID. The intended reader fetched the restricted case with HTTP 200. The alert IP was absent. |
| Access control | Vigil returned HTTP 404 for both the submitting account and an unrelated account. Both had general case permissions. |
| Restart | Reopening the same alert after restarting AEGIS retained the link. The Vigil log showed one successful case creation. |
| Interrupted submission | A submission while Vigil was unavailable stayed unconfirmed. AEGIS retained the reservation to prevent automatic resubmission. |
| Model service | The public model catalog listed the configured model. Completion requests were tested with a local test server. Paid inference and account access remain unverified. |

Vigil logged that the restricted case opened without a default SLA. Verify ownership and deadlines inside Vigil if your process depends on them. The case ID confirms creation only.

The test started at the CrowdSec local API with a synthetic alert. It did not exercise production log parsers, firewall enforcement, live SSH traffic, systemd service permissions, Vigil background investigations or provider billing. Listener ports were isolated for testing. Local configuration and service versions can change the outcome.

## Verify CrowdSec enforcement separately

On the CrowdSec host, inspect the service and the configured remediation component. The following commands are read-only. Use the equivalent service name and commands for your installation.

```bash
systemctl is-active crowdsec
cscli bouncers list
cscli decisions list
cscli metrics
```

Check that the expected bouncer is enabled and polling recently. Confirm the matching firewall or reverse proxy records in your own environment. An active decision alone does not establish that traffic was blocked. An empty list of decisions can be normal. Keep independent administrative access available when testing enforcement.

## Before enabling live traffic

1. Follow [first start and upgrades](../SECURITY.md#first-start-and-upgrades). Start without model credentials. Check that CrowdSec and AEGIS use distinct local ports. The AEGIS console defaults to 8088, the webhook to 9001 and CrowdSec's local API to 8080.
2. Configure [CrowdSec delivery](../README.md#connect-crowdsec) using the webhook credential. For CrowdSec v1.8.3, run the following from an account with access to the notification configuration.

   ```bash
   cscli notifications test aegis_local --alert '{"scenario":"lab/notification","source":{"ip":"192.0.2.96","scope":"Ip","value":"192.0.2.96"}}'
   ```

3. Confirm the alert in the dashboard. The test command can exercise a plugin even when no profile references it. Separately check that an alert matching the intended profile reaches AEGIS. Preserve existing remediation profiles.
4. Configure [Vigil](../README.md#send-an-alert-to-vigil). Use a test reader and submit one synthetic pending alert as an operator. Check the case ID, reader list and visibility from a second account. Stop if an unrelated account can read the case.
5. Verify [journal access](../README.md#read-the-ssh-journal) as the actual service account. Compare a known authentication event with local findings over a scan interval. An empty queue alone does not establish coverage.
6. Review pending alerts before enabling a [model profile](../SECURITY.md#model-credentials). Use a separate test queue for the first question. Confirm a reply and check provider usage. Active high-risk requests have no daily application cap.

Keep credentials, production alert exports, host inventory and private network settings outside Git. Use the ignored local JSON file for nonsecret deployment settings.
