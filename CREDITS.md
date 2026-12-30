# Credits and third-party software

[AEGIS contributors](https://github.com/perrccs/aegis-soc/graphs/contributors) maintain the connector, alert queue, review dashboard, scoring rules and model adapters. The [MIT License](LICENSE) covers the original AEGIS work.

## Runtime and integrations

| Project | Role | License |
| --- | --- | --- |
| [Go](https://go.dev/) | Compiler and standard library used by the AEGIS binary | [BSD 3-Clause](https://go.dev/LICENSE) |
| [CrowdSec](https://github.com/crowdsecurity/crowdsec) | Independent detection engine and HTTP notifications | [MIT](https://github.com/crowdsecurity/crowdsec/blob/master/LICENSE) |
| [Vigil](https://github.com/Vigil-SOC/vigil) | Independent case management API | [Apache 2.0](https://github.com/Vigil-SOC/vigil/blob/main/LICENSE) |

CrowdSec and Vigil run separately. This repository contains the AEGIS side of those integrations. Their names and licenses remain with their respective projects. See [verification](docs/verification.md) for the versions exercised together.

The optional journal reader recognizes reports from [ClamAV](https://www.clamav.net/), [Falco](https://falco.org/) and [Suricata](https://suricata.io/). These tools run separately. AEGIS does not distribute their binaries, signatures or rules.

## Dashboard and protocols

The alert explorer draws on [CrowdSec Console](https://docs.crowdsec.net/) for grouping and filtering, and [Vigil](https://github.com/Vigil-SOC/vigil) for incident review. The screenshots show the AEGIS dashboard with synthetic data. The adapters use public API formats and communicate with separately configured services.

The optional headline reader uses the [Microsoft Threat Intelligence feed](https://www.microsoft.com/en-us/security/blog/topic/threat-intelligence/feed/). Headlines remain attributed to Microsoft.

## Design references

- [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) inspired the conversation switcher and side question layout. AEGIS implements its own read-only checks and chat interface.

- [krugis/nazar](https://github.com/krugis/nazar) informed the review of priority and rate limits during alert bursts.
- [Eduzin1504/ai-waf-soc](https://github.com/Eduzin1504/ai-waf-soc) provided examples of selective model triage and credential filtering.
- [Boukadre/soc-ambassade](https://github.com/Boukadre/soc-ambassade) informed the end-to-end workflow checks.
- [Prometheus management API](https://prometheus.io/docs/prometheus/latest/management_api/) and [Kubernetes probes](https://kubernetes.io/docs/concepts/configuration/liveness-readiness-startup-probes/) informed the separate liveness and readiness checks.

These references describe design influences. They are independent of AEGIS and are not required dependencies.

## Model protocols

The adapters use [Chat Completions](https://platform.openai.com/docs/api-reference/chat), [Responses](https://platform.openai.com/docs/api-reference/responses), [Azure OpenAI](https://learn.microsoft.com/azure/ai-foundry/openai/), [Anthropic Messages](https://docs.anthropic.com/en/api/messages), [Gemini generateContent](https://ai.google.dev/api/generate-content) and [Ollama chat](https://docs.ollama.com/api/chat). No model weights or service credentials are included. Check the provider's service terms and the selected model's license before sending data.
