package config

import (
	"errors"
	"os"
	"strings"

	"aegis-soc/internal/guard"
)

// Older installs supplied a key separately. Never send it to a custom host.
const legacyEndpoint = "https://integrate.api.nvidia.com/v1"

type legacyProvider struct {
	Key      string `json:"nim_api_key"`
	Endpoint string `json:"nim_base_url"`
	Model    string `json:"nim_model"`
}

var legacyVars = []string{"NIM_API_KEY", "NIM_API_KEY_FILE", "NIM_MODEL", "NIM_BASE_URL"}

func legacyConfigured() bool {
	for _, name := range legacyVars {
		if os.Getenv(name) != "" {
			return true
		}
	}
	return false
}

func ClearProviderEnv() {
	for _, name := range legacyVars {
		os.Unsetenv(name)
	}
	os.Unsetenv("AEGIS_PROVIDER_DIR")
}

func validDestination(c *Config) bool {
	return !strings.Contains(c.ModelKey, "nvapi-") || (c.Protocol == "openai" && c.ModelURL == legacyEndpoint)
}

func (l legacyProvider) load(c *Config) error {
	if endpoint := os.Getenv("NIM_BASE_URL"); endpoint != "" {
		l.Endpoint = endpoint
	}
	if l.Endpoint != "" && strings.TrimRight(l.Endpoint, "/") != legacyEndpoint {
		return errors.New("legacy credentials require the official endpoint")
	}
	key := os.Getenv("NIM_API_KEY")
	if path := os.Getenv("NIM_API_KEY_FILE"); path != "" {
		if key != "" {
			return errors.New("choose only one legacy key source")
		}
		var err error
		key, err = guard.ReadSecret(path)
		if err != nil {
			return errors.New("cannot load legacy model key")
		}
	}
	if key == "" {
		return nil
	}
	if model := os.Getenv("NIM_MODEL"); model != "" {
		l.Model = model
	}
	if l.Model == "" {
		l.Model = "nvidia/nemotron-3.5-super-vl-120b-a12b"
	}
	c.Protocol, c.ModelURL, c.Model, c.ModelKey = "openai", legacyEndpoint, l.Model, key
	return nil
}
