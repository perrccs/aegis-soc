# Verification and rollout

AEGIS v0.5.1 was tested with synthetic alerts on Linux. The integration test ran the official CrowdSec v1.8.3 Linux release, the AEGIS binary and the [Vigil API at 9148923](https://github.com/Vigil-SOC/vigil/tree/9148923fbed6232ee4f02cf0266e8a356ac3431d). Vigil used a fresh PostgreSQL 16 database migrated with its own upgrade command, its application database role and Redis. The test used separate credentials for the submitting account, intended reader and unrelated user.

## Observed behavior

| Check | Result |
| --- | --- |
| CrowdSec plugin | The stock HTTP plugin delivered a synthetic alert through the [example template](../README.md#notification-format). |
| CrowdSec local API | A local machine authenticated, submitted a synthetic IP alert and received HTTP 201. A notification profile delivered it to AEGIS. |
| AEGIS | The dashboard showed the pending medium alert with risk 40. NVIDIA was disabled. |
| Vigil case creation | Operator confirmation returned a case ID. The intended reader fetched the restricted case with HTTP 200. The alert IP was absent. |
| Access control | Vigil returned HTTP 404 for both the submitting account and an unrelated account. Both had general case permissions. |
| Restart | Reopening the same alert after restarting AEGIS retained the link. The Vigil log showed one successful case creation. |
| Interrupted submission | A submission while Vigil was unavailable stayed unconfirmed. AEGIS retained the reservation to prevent automatic resubmission. |
| NVIDIA | The public model catalog listed the configured model. Completion requests were tested with a local test server. Paid inference and account access remain unverified. |

Vigil logged that the restricted case opened without a default SLA. Verify ownership and deadlines inside Vigil if your process depends on them. The case ID confirms creation only.

The test started at the CrowdSec local API with a synthetic alert. It did not exercise production log parsers, firewall enforcement, live SSH traffic, systemd service permissions, Vigil background investigations or NVIDIA billing. Listener ports were isolated for testing. Local configuration and service versions can change the outcome.

## Before enabling live traffic

1. Follow [first start and upgrades](../SECURITY.md#first-start-and-upgrades). Start without model credentials. Check that CrowdSec and AEGIS use distinct local ports. The AEGIS console defaults to 8088, the webhook to 9001 and CrowdSec's local API to 8080.
2. Configure [CrowdSec delivery](../README.md#connect-crowdsec) using the webhook credential. For CrowdSec v1.8.3, run the following from an account with access to the notification configuration.

   ```bash
   cscli notifications test aegis_local --alert '{"scenario":"lab/notification","source":{"ip":"192.0.2.96","scope":"Ip","value":"192.0.2.96"}}'
   ```

3. Confirm the alert in the dashboard. The test command can exercise a plugin even when no profile references it. Separately check that an alert matching the intended profile reaches AEGIS. Preserve existing remediation profiles.
4. Configure [Vigil](../README.md#send-an-alert-to-vigil). Use a test reader and submit one synthetic pending alert as an operator. Check the case ID, reader list and visibility from a second account. Stop if an unrelated account can read the case.
5. Verify [journal access](../README.md#read-the-ssh-journal) as the actual service account. Compare a known authentication event with local findings over a scan interval. An empty queue alone does not establish coverage.
6. Review pending alerts before adding an [NVIDIA key](../SECURITY.md#keep-nvidia-credentials-outside-the-checkout). Use a separate test queue for the first question. Confirm a reply and check provider usage. Active high-risk requests have no daily application cap.

Keep credentials, production alert exports, host inventory and private network settings outside Git. Use the ignored local JSON file for nonsecret deployment settings.
