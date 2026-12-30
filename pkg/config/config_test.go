package config

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestEnvironmentOverridesSample(t *testing.T) {
	t.Setenv("NIM_API_KEY_FILE", "")
	t.Setenv("NIM_API_KEY", "test")
	t.Setenv("NIM_MODEL", "override")
	cfg, err := Load("../../configs/aegis.json")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ModelKey != "test" || cfg.Model != "override" {
		t.Fatal("environment ignored")
	}
}

func TestInvalidActivation(t *testing.T) {
	for _, field := range []string{`"automatic_min_interval":"0s"`, `"manual_only_scenarios":["*"]`, `"daily_token_budget":-1`, `"minimum_risk_score":101`, `"correlation_window":"0s"`, `"duplicate_cooldown":"oops"`} {
		path := t.TempDir() + "/cfg.json"
		if err := os.WriteFile(path, []byte(`{"ai_activation":{`+field+`}}`), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Errorf("accepted %s", field)
		}
	}
}

func TestCredentialIsolation(t *testing.T) {
	path := t.TempDir() + "/key"
	const value = "nvapi-exampletestcredential"
	if err := os.WriteFile(path, []byte(value+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NIM_API_KEY_FILE", path)
	t.Setenv("NIM_API_KEY", "")
	t.Setenv("NIM_BASE_URL", "")
	cfg, err := Load("")
	if err != nil || cfg.ModelKey != value {
		t.Fatal("key file rejected")
	}
	data, err := json.Marshal(cfg)
	if err != nil || strings.Contains(string(data), value) {
		t.Fatal("key in serialized config")
	}
	for _, url := range []string{"http://127.0.0.1:8000/v1", "https://example.org/v1", "https://integrate.api.nvidia.com.example.org/v1"} {
		t.Setenv("NIM_BASE_URL", url)
		if _, err := Load(""); err == nil {
			t.Fatal("accepted custom endpoint")
		}
	}
	t.Setenv("NIM_BASE_URL", "")
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(""); err == nil {
		t.Fatal("accepted readable credential")
	}
	t.Setenv("NIM_API_KEY_FILE", "")
	for _, bad := range []string{`{"nim_api_key":"unsafe"}`, `{"listen_addr":":8080"}`, `{"crowdsec_webhook_addr":"0.0.0.0:9001"}`} {
		if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Fatal("unsafe config accepted")
		}
	}
}

func TestRejectVigilTokenForNIM(t *testing.T) {
	t.Setenv("NIM_API_KEY_FILE", "")
	t.Setenv("NIM_API_KEY", "vgl_api_synthetic_test_only")
	if _, err := Load("../../configs/aegis.json"); err == nil {
		t.Fatal("accepted Vigil token for NVIDIA")
	}
}

func TestStockCrowdSecCoexistence(t *testing.T) {
	for _, name := range []string{"NIM_API_KEY", "NIM_API_KEY_FILE", "NIM_BASE_URL"} {
		t.Setenv(name, "")
	}
	for _, path := range []string{"", "../../configs/aegis.json"} {
		c, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if c.ListenAddr != "127.0.0.1:8088" || c.CrowdSecWebhookAddr != "127.0.0.1:9001" {
			t.Fatalf("unexpected local listeners for %q", path)
		}
		if len(c.Allowlist) != 1 || c.Allowlist[0] != "127.0.0.1" {
			t.Fatalf("unexpected trusted sources for %q", path)
		}
	}
}

func TestInvalidDeploymentSettings(t *testing.T) {
	path := t.TempDir() + "/config.json"
	for _, body := range []string{"null", `{"signed_webhok":true}`, `{"ai_activation":{"daily_request_limt":0}}`, `{"resource_mode":"offlne"}`, `{"allowlist":["192.0.2.0/24"]}`, `{"queue_path":""}`} {
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Errorf("accepted %s", body)
		}
	}
}

func TestHostChecksDefaultOnAndRespectOptOut(t *testing.T) {
	t.Setenv("AEGIS_PROVIDER_DIR", "off")
	for _, tt := range []struct {
		data string
		want bool
	}{
		{`{}`, true},
		{`{"scan_ssh_journal":false}`, true},
		{`{"scan_host_journal":false,"file_integrity":false,"tcp_pressure":false}`, false},
	} {
		path := t.TempDir() + "/config.json"
		if err := os.WriteFile(path, []byte(tt.data), 0600); err != nil {
			t.Fatal(err)
		}
		c, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if c.HostJournal != tt.want || c.FileIntegrity != tt.want || c.TCPPressure != tt.want || c.ThreatFeed {
			t.Fatal("incorrect monitoring defaults")
		}
	}
}
