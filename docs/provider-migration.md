# moving an existing installation to provider profiles

just installed ALYA? you can leave the AI part off. there's no model endpoint set by default

wanna use one? pick a [profile](../README.md#choose-a-model-provider). chat and automatic assessments both use that same profile

## earlier NVIDIA installations

existing `NIM_API_KEY_FILE` or `NIM_API_KEY` installations still work with the original pinned endpoint. keep only one key source. the compatibility loader understands `NIM_MODEL`, `NIM_BASE_URL`, `nim_model` and `nim_base_url`. it rejects credentials in JSON and refuses to redirect legacy keys to custom endpoints

to move to a profile, create a new private directory using the [remote setup](../README.md#create-a-remote-profile). for NVIDIA NIM, choose `openai`, set the base URL to `https://integrate.api.nvidia.com/v1` and select a model available to your account. keys beginning with `nvapi-` are restricted to this endpoint and protocol. keep the credential file outside Git

before you switch, clear the old settings wherever you actually start ALYA. if systemd starts it, unsetting stuff in your terminal won't help

```bash
unset NIM_API_KEY NIM_API_KEY_FILE NIM_MODEL NIM_BASE_URL
```

remove retired fields from your local JSON after migration. set `ALYA_PROVIDER_DIR` to the new absolute path and restart. check the host and model in the dashboard before sending a test question. never put another provider’s key into a legacy variable. use `ALYA_PROVIDER_DIR=off` to suppress all inference, including inherited settings

## metrics

use `alya_model_requests_total` and `alya_model_errors_total`. the older `alya_nim_requests_total` and `alya_nim_errors_total` remain aliases for existing scrapers. summing the aliases with the new counters double counts requests
