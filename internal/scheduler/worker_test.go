package scheduler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"aegis-soc/internal/queue"
	"aegis-soc/internal/testutil"
	"aegis-soc/pkg/config"
)

func TestLocalScansContinueDuringInference(t *testing.T) {
	calls := make(chan time.Time, 4)
	release := make(chan struct{})
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls <- time.Now()
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		fmt.Fprint(w, `{"choices":[{"message":{"content":"Review event"}}]}`)
	}))
	defer model.Close()
	done := make(chan struct{})
	cfg := &config.Config{
		ResourceMode: "normal", ScanDuration: 20 * time.Millisecond,
		Protocol: "openai", ModelURL: model.URL, ModelKey: "synthetic", TokenBudgetPerInc: 5000,
		Activation: config.Activation{Enabled: true, Threshold: 80, AutomaticDuration: 300 * time.Millisecond, CooldownDuration: time.Hour, ManualScenarios: []string{"lab/noise"}},
	}
	q := testutil.Queue(t, filepath.Join(t.TempDir(), "queue"))
	s := New(q, cfg)
	for i, name := range []string{"LAB/NOISE", "lab/normal", "lab/noise"} {
		e := queue.Event{Source: "crowdsec", Type: name, SrcIP: fmt.Sprintf("192.0.2.%d", i+1), Status: "pending", Level: 1, Risk: 80, Decision: "flagged", Severity: "high"}
		if i == 2 {
			e.Risk = 90
			e.Severity = "critical"
		}
		if _, err := q.Enqueue(e); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	go func() { defer close(done); s.RunScans(ctx) }()
	defer func() { cancel(); <-done }()
	released := false
	defer func() {
		if !released {
			close(release)
		}
	}()
	var first time.Time
	select {
	case first = <-calls:
	case <-ctx.Done():
		t.Fatal("no automatic request")
	}
	p := s.Activity()
	if p.Event == nil || *p.Event != 2 {
		t.Fatal("critical alert did not take priority")
	}
	for !s.Activity().LastScan.After(p.LastScan) {
		select {
		case <-ctx.Done():
			t.Fatal("local scans stalled")
		case <-time.After(5 * time.Millisecond):
		}
	}
	close(release)
	released = true
	select {
	case second := <-calls:
		if second.Sub(first) < 200*time.Millisecond {
			t.Fatal("unpaced provider calls")
		}
	case <-ctx.Done():
		t.Fatal("deferred alert never processed")
	}
	manual, _ := q.Lookup(0)
	normal, _ := q.Lookup(1)
	if manual.Investigation != nil || normal.Investigation == nil || manual.Status != "pending" {
		t.Fatal("incorrect triage routing")
	}
}
