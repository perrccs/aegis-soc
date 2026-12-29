package config

import (
	"os"
	"testing"
)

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

func TestInvalidActivation(t *testing.T) {
	for _, field := range []string{`"shadow_mode":false`, `"daily_token_budget":-1`, `"minimum_risk_score":101`, `"correlation_window":"0s"`, `"duplicate_cooldown":"oops"`} {
		path := t.TempDir() + "/cfg.json"
		if err := os.WriteFile(path, []byte(`{"ai_activation":{`+field+`}}`), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Errorf("accepted %s", field)
		}
	}
}
