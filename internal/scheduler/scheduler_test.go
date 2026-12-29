package scheduler

import (
	"path/filepath"
	"sync"
	"testing"
	"time"

	"aegis-soc/internal/queue"
	"aegis-soc/internal/testutil"
	"aegis-soc/pkg/config"
)

func TestShadow(t *testing.T) {
	cfg, err := config.Load("../../configs/aegis.json")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Activation.Shadow = true
	s := New(nil, cfg)
	now := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	var history []queue.Event
	check := func(ip, scenario, severity, want string) {
		t.Helper()
		e := queue.Event{Level: 1, CreatedAt: now, SrcIP: ip, Type: scenario, Severity: severity}
		s.evaluate(&e, history)
		if e.Decision != want {
			t.Fatalf("%+v want %s", e, want)
		}
		if (e.Reserved > 0) != (want == "would_activate") {
			t.Fatal(e)
		}
		history = append(history, e)
	}
	check("a", "first", "high", "below_threshold")
	check("a", "FIRST", "high", "below_threshold")
	check("b", "second", "medium", "below_threshold")
	now = now.Add(10 * time.Minute)
	check("a", "second", "medium", "below_threshold")
	check("a", "first", "high", "would_activate")
	check("a", "third", "high", "cooldown")
	check("a", "third", "critical", "would_activate")
	check("a", "fourth", "critical", "cooldown")
	now = now.Add(time.Hour)
	check("a", "fourth", "critical", "would_activate")
	cfg.ResourceMode = "offline"
	check("b", "first", "critical", "deferred")
	cfg.ResourceMode = "normal"
	check("b", "first", "critical", "would_activate")
	check("c", "first", "critical", "budget_exhausted")
	now = now.Add(13 * time.Hour)
	check("c", "first", "critical", "would_activate")
	cfg.Activation.Enabled = false
	check("d", "first", "critical", "disabled")
}

func TestConcurrentReservationAndRestart(t *testing.T) {
	cfg, err := config.Load("")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Activation.Shadow = true
	path := filepath.Join(t.TempDir(), "events.json")
	s := New(testutil.Queue(t, path), cfg)
	e := queue.Event{Level: 1, Severity: "critical", SrcIP: "192.0.2.1", Status: "pending"}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if _, err := s.Enqueue(e); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	q := testutil.Queue(t, path)
	pending, _ := q.Pending(0)
	sum := 0
	for _, p := range pending {
		sum += p.Reserved
	}
	if sum != 5000 || len(pending) != 8 {
		t.Fatal(sum, len(pending))
	}
	saved, err := New(q, cfg).Enqueue(e)
	if err != nil || saved.Decision != "cooldown" {
		t.Fatal(saved, err)
	}
}

func TestCriticalAfterMediumAtMaximumThreshold(t *testing.T) {
	cfg, err := config.Load("")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Activation.Shadow = true
	cfg.Activation.Threshold = 100
	now := time.Now()
	prior := queue.Event{SrcIP: "192.0.2.2", Level: 1, Severity: "medium", Type: "first", CreatedAt: now.Add(-time.Minute)}
	event := queue.Event{SrcIP: prior.SrcIP, Level: 1, Severity: "critical", Type: "second", CreatedAt: now}
	New(nil, cfg).evaluate(&event, []queue.Event{prior})
	if event.Risk != 100 || event.Decision != "would_activate" {
		t.Fatalf("got score %d decision %s", event.Risk, event.Decision)
	}
}

func TestLocalScan(t *testing.T) {
	cfg, err := config.Load("../../configs/aegis.json")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Activation.Shadow || cfg.ScanDuration != 15*time.Minute {
		t.Fatal("unexpected defaults")
	}
	q := testutil.Queue(t, filepath.Join(t.TempDir(), "events.json"))
	s := New(q, cfg)
	add := func(ip, scenario, severity string) queue.Event {
		t.Helper()
		e, err := s.Enqueue(queue.Event{Level: 1, Status: "pending", SrcIP: ip, Type: scenario, Severity: severity})
		if err != nil || e.Reserved != 0 {
			t.Fatal(e, err)
		}
		return e
	}
	first := add("a", "one", "critical")
	if first.Decision != "flagged" {
		t.Fatal(first)
	}
	add("b", "one", "medium")
	add("b", "two", "medium")
	add("c", "one", "high")
	add("c", "ONE", "high")
	add("c", "one", "high")
	if got := s.Scan(time.Now()); len(got) != 1 || got["a"] != 0 {
		t.Fatal(got)
	}
	if err := q.UpdateStatus(first.ID, "reviewed"); err != nil {
		t.Fatal(err)
	}
	b := add("b", "two", "medium")
	c := add("c", "two", "medium")
	got := s.Scan(time.Now().Add(45 * time.Minute))
	if len(got) != 2 || got["b"] != b.ID || got["c"] != c.ID {
		t.Fatal(got)
	}
	if len(s.Scan(time.Now().Add(61*time.Minute))) != 0 {
		t.Fatal("expired findings")
	}
}
