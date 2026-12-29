package ingestion

import (
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"aegis-soc/internal/policy"
	"aegis-soc/internal/scheduler"
	"aegis-soc/internal/testutil"
	"aegis-soc/pkg/config"
)

func TestWebhook(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data", "events.json")
	q := testutil.Queue(t, path)
	s := receiver{sched: scheduler.New(q, &config.Config{}), pol: policy.New([]string{"127.0.0.1"})}
	const valid = `{"scenario":"test","source_ip":"192.0.2.1","severity":"HIGH"}`
	for _, tc := range []struct {
		method, body string
		code         int
	}{
		{"GET", valid, 405}, {"POST", valid + valid, 400}, {"POST", strings.Repeat("a", 65537), 413},
		{"POST", strings.Replace(valid, "192.0.2.1", "bad", 1), 400},
		{"POST", strings.Replace(valid, "HIGH", "unknown", 1), 400},
		{"POST", strings.Replace(valid, "HIGH", "low", 1), 202},
		{"POST", strings.Replace(valid, "192.0.2.1", "::ffff:127.0.0.1", 1), 202},
		{"POST", valid, 202},
	} {
		w := httptest.NewRecorder()
		s.handleCrowdSec(w, httptest.NewRequest(tc.method, "/webhooks/crowdsec", strings.NewReader(tc.body)))
		if w.Code != tc.code {
			t.Errorf("got %d want %d: %s", w.Code, tc.code, w.Body.String())
		}
	}
	pending, err := testutil.Queue(t, path).Pending(0)
	if err != nil || len(pending) != 1 || pending[0].ID != 2 || pending[0].Level != 1 || pending[0].Severity != "high" {
		t.Fatalf("unexpected pending events %v %v", pending, err)
	}
}
