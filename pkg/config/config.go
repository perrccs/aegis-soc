// Package config loads AEGIS SOC configuration from JSON and environment.
package config

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"time"
)

type Activation struct {
	RoutineLimit     int           `json:"daily_request_limit"`
	Enabled          bool          `json:"enabled"`
	Shadow           bool          `json:"shadow_mode"`
	Threshold        int           `json:"minimum_risk_score"`
	Window           string        `json:"correlation_window"`
	Cooldown         string        `json:"duplicate_cooldown"`
	Daily            int           `json:"daily_token_budget"`
	WindowDuration   time.Duration `json:"-"`
	CooldownDuration time.Duration `json:"-"`
}

// Config holds the full AEGIS SOC configuration.
type Config struct {
	Journal             bool          `json:"scan_ssh_journal"`
	ScanInterval        string        `json:"scan_interval"`
	ScanDuration        time.Duration `json:"-"`
	Activation          Activation    `json:"ai_activation"`
	ListenAddr          string        `json:"listen_addr"`
	CrowdSecWebhookAddr string        `json:"crowdsec_webhook_addr"`
	QueuePath           string        `json:"queue_path"`
	NIMBaseURL          string        `json:"nim_base_url"`
	NIMAPIKey           string        `json:"nim_api_key"`
	NIMModel            string        `json:"nim_model"`
	Allowlist           []string      `json:"allowlist"`
	MaxBanDuration      string        `json:"max_ban_duration"`
	ResourceMode        string        `json:"resource_mode"`
	TokenBudgetPerInc   int           `json:"token_budget_per_incident"`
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
		Journal: true, NIMBaseURL: "https://integrate.api.nvidia.com/v1",
		ScanInterval:        "15m",
		Activation:          Activation{RoutineLimit: 6, Enabled: true, Shadow: false, Threshold: 80, Window: "10m", Cooldown: "1h", Daily: 20000},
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

	a := &cfg.Activation
	if a.RoutineLimit < 0 {
		return nil, fmt.Errorf("daily_request_limit cannot be negative")
	}
	if a.Threshold < 1 || a.Threshold > 100 || a.Daily < 0 || cfg.TokenBudgetPerInc <= 0 {
		return nil, fmt.Errorf("risk score must be 1–100, daily budget nonnegative and incident budget positive")
	}
	var err error
	cfg.ScanDuration, err = time.ParseDuration(cfg.ScanInterval)
	if err != nil || cfg.ScanDuration < time.Second {
		return nil, fmt.Errorf("scan_interval must be at least 1s")
	}
	a.WindowDuration, err = time.ParseDuration(a.Window)
	if err != nil || a.WindowDuration <= 0 {
		return nil, fmt.Errorf("invalid correlation_window")
	}
	a.CooldownDuration, err = time.ParseDuration(a.Cooldown)
	if err != nil || a.CooldownDuration <= 0 {
		return nil, fmt.Errorf("invalid duplicate_cooldown")
	}
	cfg.NIMAPIKey = getEnv("NIM_API_KEY", cfg.NIMAPIKey)
	cfg.NIMModel = getEnv("NIM_MODEL", cfg.NIMModel)
	cfg.NIMBaseURL = getEnv("NIM_BASE_URL", cfg.NIMBaseURL)
	if cfg.NIMAPIKey != "" && cfg.Activation.Enabled && !cfg.Activation.Shadow {
		endpoint, err := url.Parse(cfg.NIMBaseURL)
		if err != nil || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" {
			return nil, fmt.Errorf("invalid NIM base URL")
		}
		ip, _ := netip.ParseAddr(endpoint.Hostname())
		if endpoint.Scheme != "https" && !(endpoint.Scheme == "http" && ip.IsLoopback()) {
			return nil, fmt.Errorf("NIM requires HTTPS except on loopback")
		}
		if cfg.TokenBudgetPerInc < 1024 {
			return nil, fmt.Errorf("live NIM requires at least 1024 reserved tokens per incident")
		}
	}
	return cfg, nil
}
