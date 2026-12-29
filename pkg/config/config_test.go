package config

import "testing"

func TestEnvironmentOverridesSample(t *testing.T) {
	t.Setenv("NIM_API_KEY", "test")
	t.Setenv("NIM_MODEL", "override")
	cfg, err := Load("../../configs/aegis.json")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.NIMAPIKey != "test" || cfg.NIMModel != "override" {
		t.Fatal("environment ignored")
	}
}
