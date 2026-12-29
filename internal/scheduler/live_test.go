package scheduler

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"aegis-soc/internal/queue"
	"aegis-soc/internal/testutil"
	"aegis-soc/pkg/config"
)

func TestJournalAndLiveGate(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		b, _ := io.ReadAll(r.Body)
		if r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer dummy" || strings.Contains(string(b), "192.0.2.") || strings.Contains(string(b), "secret") {
			t.Error("bad request or private data sent")
		}
		fmt.Fprint(w, `{"choices":[{"message":{"content":"Check authentication records"}}]}`)
	}))
	defer server.Close()
	t.Setenv("NIM_API_KEY", "dummy")
	t.Setenv("NIM_BASE_URL", "")
	t.Setenv("NIM_API_KEY_FILE", "")
	cfg, err := config.Load("")
	if err == nil {
		cfg.NIMBaseURL = server.URL + "/v1"
	}
	if err != nil {
		t.Fatal(err)
	}
	cfg.Activation.AutomaticDuration = time.Nanosecond // Exercise separate incidents without a wall-clock wait.
	cfg.Activation.Daily = 5000
	cfg.Allowlist = []string{"192.0.2.2"}
	path := filepath.Join(t.TempDir(), "events.json")
	s := New(testutil.Queue(t, path), cfg)
	run := func() { s.investigate(context.Background(), s.q.RecentPending(time.Now().Add(-time.Hour))) }
	var lines strings.Builder
	for ip := 1; ip <= 2; ip++ {
		for i := 0; i < 6; i++ {
			action := "Failed"
			if i == 5 {
				action = "Accepted"
			}
			fmt.Fprintf(&lines, "{\"__CURSOR\":\"%d-%d\",\"MESSAGE\":\"%s password for secret from 192.0.2.%d port 4444 ssh2\"}\n", ip, i, action, ip)
		}
	}
	batch, err := journalAlerts(strings.NewReader(lines.String()))
	events := batch.events
	if err != nil || len(events) != 2 {
		t.Fatal(events, err)
	}
	for range 2 {
		if err := s.storeJournal(events); err != nil {
			t.Fatal(err)
		}
	}
	pending, _ := s.q.Pending(0)
	if len(pending) != 1 || pending[0].Severity != "critical" {
		t.Fatal(pending)
	}
	cfg.Activation.Shadow = true
	run()
	cfg.Activation.Shadow = false
	cfg.ResourceMode = "offline"
	run()
	cfg.ResourceMode = "normal"
	cfg.NIMAPIKey = ""
	run()
	cfg.NIMAPIKey = "dummy"
	if calls.Load() != 0 {
		t.Fatal("unexpected request")
	}
	run()
	s = New(testutil.Queue(t, path), cfg)
	event, err := s.q.Lookup(0)
	if err != nil || event.Investigation == nil || event.Investigation.Report != "Check authentication records" || event.Status != "pending" {
		t.Fatal(event, err)
	}
	if _, err := s.Enqueue(queue.Event{Source: "crowdsec", SrcIP: "192.0.2.3", Type: "secret", Severity: "critical", Level: 1, Status: "pending"}); err != nil {
		t.Fatal(err)
	}
	run()
	if calls.Load() != 2 {
		t.Fatal("high-risk incident blocked by token estimate or restart guard failed")
	}
}

func TestNoRetryOnProviderFailure(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(429)
	}))
	defer server.Close()
	t.Setenv("NIM_API_KEY", "dummy")
	t.Setenv("NIM_BASE_URL", "")
	t.Setenv("NIM_API_KEY_FILE", "")
	cfg, err := config.Load("")
	if err == nil {
		cfg.NIMBaseURL = server.URL
	}
	if err != nil {
		t.Fatal(err)
	}
	s := New(testutil.Queue(t, filepath.Join(t.TempDir(), "events.json")), cfg)
	for _, severity := range []string{"high", "critical"} {
		if _, err := s.Enqueue(queue.Event{Source: "crowdsec", SrcIP: "192.0.2.1", Type: "test", Severity: severity, Level: 1, Status: "pending"}); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		s.investigate(context.Background(), s.q.RecentPending(time.Time{}))
	}
	e, _ := s.q.Lookup(1)
	if calls.Load() != 1 || e.Investigation == nil || e.Investigation.State != "failed" {
		t.Fatal(e, calls.Load())
	}
}

func TestRiskExemption(t *testing.T) {
	cfg, err := config.Load("")
	if err != nil {
		t.Fatal(err)
	}
	s := New(nil, cfg)
	now := time.Now()
	e := queue.Event{CreatedAt: now, Level: 1, Status: "pending", Risk: 80, Decision: "flagged", Source: "crowdsec", Severity: "high", SrcIP: "192.0.2.1"}
	if !s.HighRisk(e, now) || s.HighRisk(e, now.Add(61*time.Minute)) {
		t.Fatal("incorrect time window")
	}
	cfg.Activation.Threshold = 90
	if s.HighRisk(e, now) {
		t.Fatal("ignored updated threshold")
	}
	cfg.Activation.Threshold = 80
	cfg.Allowlist = []string{e.SrcIP}
	if s.HighRisk(e, now) {
		t.Fatal("ignored allowlist")
	}
}
