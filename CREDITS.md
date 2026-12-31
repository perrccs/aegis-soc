# Credits and third-party software

[ALYA contributors](https://github.com/perrccs/alya-soc/graphs/contributors) maintain the connector, alert queue, review dashboard, scoring rules and model adapters. The [MIT License](LICENSE) covers the original ALYA work. See [third-party licenses and notices](THIRD-PARTY-LICENSES.md) for local copies and redistribution guidance.

## Runtime and integrations

| Project | Role | License |
| --- | --- | --- |
| [Go](https://go.dev/) | Compiler and standard library used by the ALYA binary | [BSD 3-Clause](https://go.dev/LICENSE) |
| [CrowdSec](https://github.com/crowdsecurity/crowdsec) | Independent detection engine and HTTP notifications | [MIT](https://github.com/crowdsecurity/crowdsec/blob/master/LICENSE) |
| [Vigil](https://github.com/Vigil-SOC/vigil) | Independent case management API | [Apache 2.0](https://github.com/Vigil-SOC/vigil/blob/main/LICENSE) |

CrowdSec and Vigil run separately. This repository contains the ALYA side of those integrations. Their names and licenses remain with their respective projects. See [verification](docs/verification.md) for the versions exercised together.

The [sensor helper](docs/sensors.md) downloads [Falco](https://github.com/falcosecurity/falco) (Apache 2.0) and the [community Docker image](https://github.com/jasonish/docker-suricata) of [Suricata](https://github.com/OISF/suricata) (GPLv2 engine). [suricata-update](https://github.com/OISF/suricata-update) retrieves [Emerging Threats Open](https://rules.emergingthreats.net/open/) rules from Proofpoint. [ClamAV](https://www.clamav.net/) is a separate optional installation.

The MIT license for ALYA excludes these engines, images, dependencies and rule sets. Their respective licenses and notices apply. Git tracks the helper, configuration and image references. Before redistributing an offline cache, review each component's terms, including source and notice obligations.

## Dashboard and protocols

The alert explorer draws on [CrowdSec Console](https://docs.crowdsec.net/) for grouping and filtering, and [Vigil](https://github.com/Vigil-SOC/vigil) for incident review. The screenshots show the ALYA dashboard with synthetic data. The adapters use public API formats and communicate with separately configured services.

The optional headline reader uses the [Microsoft Threat Intelligence feed](https://www.microsoft.com/en-us/security/blog/topic/threat-intelligence/feed/). Headlines remain attributed to Microsoft.

## Design references

- [beenuar/AiSOC](https://github.com/beenuar/AiSOC) inspired the incident timeline, retrospective checks and operator review workflow. ALYA implements these independently.

- [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) inspired the conversation switcher and side question layout. ALYA implements its own read-only checks and chat interface.

- [krugis/nazar](https://github.com/krugis/nazar) informed the review of priority and rate limits during alert bursts.
- [Eduzin1504/ai-waf-soc](https://github.com/Eduzin1504/ai-waf-soc) provided examples of selective model triage and credential filtering.
- [Boukadre/soc-ambassade](https://github.com/Boukadre/soc-ambassade) informed the end-to-end workflow checks.
- [Prometheus management API](https://prometheus.io/docs/prometheus/latest/management_api/) and [Kubernetes probes](https://kubernetes.io/docs/concepts/configuration/liveness-readiness-startup-probes/) informed the separate liveness and readiness checks.

These references describe design influences. They are independent of ALYA and are not required dependencies.

## Model protocols

The adapters use [Chat Completions](https://platform.openai.com/docs/api-reference/chat), [Responses](https://platform.openai.com/docs/api-reference/responses), [Azure OpenAI](https://learn.microsoft.com/azure/ai-foundry/openai/), [Anthropic Messages](https://docs.anthropic.com/en/api/messages), [Gemini generateContent](https://ai.google.dev/api/generate-content) and [Ollama chat](https://docs.ollama.com/api/chat). No model weights or service credentials are included. Check the provider's service terms and the selected model's license before sending data.
