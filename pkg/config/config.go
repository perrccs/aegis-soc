// Package config loads ALYA configuration from JSON and environment.
package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"alya-soc/internal/guard"
)

type Activation struct {
	ManualScenarios   []string      `json:"manual_only_scenarios"`
	AutomaticInterval string        `json:"automatic_min_interval"`
	AutomaticDuration time.Duration `json:"-"`
	RoutineLimit      int           `json:"daily_request_limit"`
	Enabled           bool          `json:"enabled"`
	Shadow            bool          `json:"shadow_mode"`
	Threshold         int           `json:"minimum_risk_score"`
	Window            string        `json:"correlation_window"`
	Cooldown          string        `json:"duplicate_cooldown"`
	Daily             int           `json:"daily_token_budget"`
	WindowDuration    time.Duration `json:"-"`
	CooldownDuration  time.Duration `json:"-"`
}

// Config holds the full ALYA configuration.
type Config struct {
	TCPPressure          bool          `json:"tcp_pressure"`
	FileIntegrity        bool          `json:"file_integrity"`
	HostJournal          bool          `json:"scan_host_journal"`
	Protocol             string        `json:"-"`
	RequireExistingState bool          `json:"require_existing_state"`
	SignedWebhook        bool          `json:"signed_webhook"`
	IndicatorFile        string        `json:"indicator_file,omitempty"`
	ThreatFeed           bool          `json:"threat_feed"`
	Journal              bool          `json:"scan_ssh_journal"`
	ScanInterval         string        `json:"scan_interval"`
	ScanDuration         time.Duration `json:"-"`
	Activation           Activation    `json:"ai_activation"`
	ListenAddr           string        `json:"listen_addr"`
	CrowdSecWebhookAddr  string        `json:"crowdsec_webhook_addr"`
	QueuePath            string        `json:"queue_path"`
	ModelURL             string        `json:"-"`
	ModelKey             string        `json:"-"`
	Model                string        `json:"-"`
	Allowlist            []string      `json:"allowlist"`
	ResourceMode         string        `json:"resource_mode"`
	TokenBudgetPerInc    int           `json:"token_budget_per_incident"`
}

// Load reads the host config and resolves exactly one model profile.
func Load(path string) (*Config, error) {
	cfg := &Config{
		TCPPressure:   true,
		FileIntegrity: true,
		HostJournal:   true,
		Journal:       true,
		ScanInterval:  "15m",
		Activation: Activation{
			AutomaticInterval: "10s", RoutineLimit: 6, Enabled: true,
			Threshold: 80, Window: "10m", Cooldown: "1h", Daily: 20000,
		},
		ListenAddr:          "127.0.0.1:8088",
		Allowlist:           []string{"127.0.0.1"},
		CrowdSecWebhookAddr: "127.0.0.1:9001",
		QueuePath:           "data/events.json",
		ResourceMode:        "normal",
		TokenBudgetPerInc:   5000,
	}

	var legacy legacyProvider
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		// Recognize retired fields so upgrades can keep their local file.
		var file struct {
			*Config
			*legacyProvider
			LegacyBan string `json:"max_ban_duration"`
		}
		file.Config = cfg
		file.legacyProvider = &legacy
		if !json.Valid(data) || bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
			return nil, fmt.Errorf("expected one JSON configuration object")
		}
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&file); err != nil {
			return nil, fmt.Errorf("invalid configuration: %w", err)
		}
		if legacy.Key != "" {
			return nil, fmt.Errorf("remove API keys from JSON and use an owner-only provider profile")
		}
	}
	if strings.TrimSpace(cfg.QueuePath) == "" {
		return nil, fmt.Errorf("queue_path is required")
	}
	switch cfg.ResourceMode {
	case "normal", "economy", "critical", "offline":
	default:
		return nil, fmt.Errorf("resource_mode must be normal, economy, critical or offline")
	}
	for i, raw := range cfg.Allowlist {
		ip, err := netip.ParseAddr(raw)
		if err != nil || ip.Zone() != "" {
			return nil, fmt.Errorf("allowlist entry %d must be a single IP address", i+1)
		}
	}
	a := &cfg.Activation
	for i, name := range a.ManualScenarios {
		if strings.TrimSpace(name) == "" || strings.TrimSpace(name) != name || strings.ContainsAny(name, "*?") {
			return nil, fmt.Errorf("manual_only_scenarios entry %d must be an exact scenario name", i+1)
		}
	}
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
	a.AutomaticDuration, err = time.ParseDuration(a.AutomaticInterval)
	if err != nil || a.AutomaticDuration < time.Second {
		return nil, fmt.Errorf("automatic_min_interval must be at least 1s")
	}
	a.WindowDuration, err = time.ParseDuration(a.Window)
	if err != nil || a.WindowDuration <= 0 {
		return nil, fmt.Errorf("invalid correlation_window")
	}
	a.CooldownDuration, err = time.ParseDuration(a.Cooldown)
	if err != nil || a.CooldownDuration <= 0 {
		return nil, fmt.Errorf("invalid duplicate_cooldown")
	}
	for _, addr := range []string{cfg.ListenAddr, cfg.CrowdSecWebhookAddr} {
		ap, err := netip.ParseAddrPort(addr)
		if err != nil || !ap.Addr().IsLoopback() {
			return nil, fmt.Errorf("listeners must use a numeric loopback IP and port")
		}
	}
	switch dir := os.Getenv("ALYA_PROVIDER_DIR"); dir {
	case "off": // Explicitly disable inference even if a key is inherited.
	case "":
		err = legacy.load(cfg)
	default:
		err = cfg.loadProvider(dir)
	}
	if err != nil {
		return nil, err
	}
	if strings.Contains(cfg.ModelKey, "vgl_api_") {
		return nil, fmt.Errorf("Vigil credentials cannot be used for inference")
	}
	if guard.Redact(cfg.Model, cfg.ModelKey) != cfg.Model {
		return nil, fmt.Errorf("invalid model name")
	}
	if cfg.HasProvider() && cfg.Activation.Enabled && !cfg.Activation.Shadow && cfg.TokenBudgetPerInc < 1024 {
		return nil, fmt.Errorf("live inference requires at least 1024 reserved tokens per incident")
	}
	return cfg, nil
}
