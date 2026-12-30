# Moving an existing installation to provider profiles

Fresh installations start with no inference destination. See the [profile table](../README.md#choose-a-model-provider) to configure a service. Both manual questions and automatic assessments use that one profile.

## Earlier NVIDIA installations

Existing `NIM_API_KEY_FILE` or `NIM_API_KEY` installations still work with the original pinned endpoint. Keep only one key source. The compatibility loader understands `NIM_MODEL`, `NIM_BASE_URL`, `nim_model` and `nim_base_url`. It rejects credentials in JSON and refuses to redirect legacy keys to custom endpoints.

To move to a profile, create a new private directory using the [remote setup](../README.md#create-a-remote-profile). For NVIDIA NIM, choose `openai`, set the base URL to `https://integrate.api.nvidia.com/v1` and select a model available to your account. Keys beginning with `nvapi-` are restricted to this endpoint and protocol. Keep the credential file outside Git.

Remove the old environment entries from the service manager or clear them in the launch shell before selecting a profile.

```bash
unset NIM_API_KEY NIM_API_KEY_FILE NIM_MODEL NIM_BASE_URL
```

Remove retired fields from your local JSON after migration. Set `AEGIS_PROVIDER_DIR` to the new absolute path and restart. Check the host and model in the dashboard before sending a test question. Never put another provider’s key into a legacy variable. Use `AEGIS_PROVIDER_DIR=off` to suppress all inference, including inherited settings.

## Metrics

Use `aegis_model_requests_total` and `aegis_model_errors_total`. The older `aegis_nim_requests_total` and `aegis_nim_errors_total` remain aliases for existing scrapers. Summing the aliases with the new counters double counts requests.
