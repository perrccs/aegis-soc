// Package config loads AEGIS SOC configuration from JSON and environment.
package config

import (
	"encoding/json"
	"os"
)

// Config holds the full AEGIS SOC configuration.
type Config struct {
	ListenAddr          string   `json:"listen_addr"`
	CrowdSecWebhookAddr string   `json:"crowdsec_webhook_addr"`
	QueuePath           string   `json:"queue_path"`
	NIMBaseURL          string   `json:"nim_base_url"`
	NIMAPIKey           string   `json:"nim_api_key"`
	NIMModel            string   `json:"nim_model"`
	Allowlist           []string `json:"allowlist"`
	MaxBanDuration      string   `json:"max_ban_duration"`
	ResourceMode        string   `json:"resource_mode"`
	TokenBudgetPerInc   int      `json:"token_budget_per_incident"`
}

func getEnv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// Load reads configuration from path, applying NIM environment overrides last.
func Load(path string) (*Config, error) {
	cfg := &Config{
		ListenAddr:          "127.0.0.1:8080",
		CrowdSecWebhookAddr: "127.0.0.1:9001",
		QueuePath:           "data/events.json",
		NIMModel:            "nvidia/nemotron-3.5-super-vl-120b-a12b",
		MaxBanDuration:      "24h",
		ResourceMode:        "normal",
		TokenBudgetPerInc:   5000,
	}

	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(data, cfg); err != nil {
			return nil, err
		}
	}

	cfg.NIMAPIKey = getEnv("NIM_API_KEY", cfg.NIMAPIKey)
	cfg.NIMModel = getEnv("NIM_MODEL", cfg.NIMModel)
	cfg.NIMBaseURL = getEnv("NIM_BASE_URL", cfg.NIMBaseURL)
	return cfg, nil
}
