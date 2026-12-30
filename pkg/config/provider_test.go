package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestProviderProfiles(t *testing.T) {
	for _, tc := range []struct {
		name, protocol, base, key string
		valid                     bool
	}{
		{"responses", "responses", "https://example.org/v1", "synthetic", true},
		{"azure", "azure", "https://example.org/openai/v1", "synthetic", true},
		{"gemini", "gemini", "https://example.org/v1beta", "synthetic", true},
		{"invalid-path", "gemini", "https://example.org/v1beta", "synthetic", false},
		{"ollama", "ollama", "http://127.0.0.1:11434/api", "", true},
		{"remote-ollama", "ollama", "https://example.org/api", "", false},
		{"legacy-profile", "openai", legacyEndpoint, "nvapi-example", true},
		{"openai", "openai", "https://example.org/api/v1", "synthetic", true},
		{"messages", "anthropic", "https://example.org/v1", "synthetic", true},
		{"loopback", "local", "http://127.0.0.1:11434/v1", "", true},
		{"ipv6", "local", "http://[::1]:8080/v1", "", true},
		{"remote", "local", "http://example.org/v1", "", false},
		{"local-key", "local", "http://127.0.0.1/v1", "synthetic", false},
		{"missing", "openai", "https://example.org/v1", "", false},
		{"http", "anthropic", "http://example.org/v1", "synthetic", false},
		{"unknown", "other", "https://example.org/v1", "synthetic", false},
		{"userinfo", "openai", "https://user@example.org/v1", "synthetic", false},
		{"query", "openai", "https://example.org/v1?token=test", "synthetic", false},
		{"nvidia", "openai", "https://example.org/v1", "nvapi-example", false},
		{"vigil", "openai", "https://example.org/v1", "vgl_api_example", false},
		{"mixed", "openai", "https://example.org/v1", "synthetic", false},
		{"permissions", "openai", "https://example.org/v1", "synthetic", false},
		{"symlink", "openai", "https://example.org/v1", "synthetic", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, k := range []string{"NIM_API_KEY", "NIM_API_KEY_FILE", "NIM_MODEL", "NIM_BASE_URL"} {
				t.Setenv(k, "")
			}
			d := t.TempDir()
			if err := os.Chmod(d, 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("AEGIS_PROVIDER_DIR", d)
			for k, v := range map[string]string{"protocol": tc.protocol, "base-url": tc.base, "model": "mock", "key": tc.key} {
				if v != "" {
					if err := os.WriteFile(filepath.Join(d, k), []byte(v+"\n"), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			switch tc.name {
			case "invalid-path":
				if err := os.WriteFile(d+"/model", []byte("../mock?x"), 0600); err != nil {
					t.Fatal(err)
				}
			case "mixed":
				t.Setenv("NIM_API_KEY", "test")
			case "permissions":
				if err := os.Chmod(d, 0755); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Remove(d + "/key"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("protocol", d+"/key"); err != nil {
					t.Fatal(err)
				}
			}
			c, err := Load("")
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v err=%v", tc.valid, err)
			}
			if tc.valid && (!c.HasProvider() || c.Protocol != tc.protocol || c.ModelURL != tc.base || c.ModelKey != tc.key || c.Model != "mock") {
				t.Fatal("profile mismatch")
			}
		})
	}
}

func TestNoDefaultModel(t *testing.T) {
	for _, v := range legacyVars {
		t.Setenv(v, "")
	}
	for _, dir := range []string{"", "off"} {
		t.Setenv("AEGIS_PROVIDER_DIR", dir)
		if dir == "off" {
			t.Setenv("NIM_API_KEY", "inherited")
		}
		c, err := Load("../../configs/aegis.json")
		if err != nil || c.HasProvider() || c.ModelURL != "" || c.Protocol != "" || c.Model != "" {
			t.Fatal("unexpected provider", err)
		}
	}
}
