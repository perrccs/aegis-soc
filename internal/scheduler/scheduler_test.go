package scheduler

import (
	"path/filepath"
	"sync"
	"testing"
	"time"

	"aegis-soc/internal/queue"
	"aegis-soc/pkg/config"
)

func TestShadow(t *testing.T) {
	cfg, err := config.Load("../../configs/aegis.json")
	if err != nil {
		t.Fatal(err)
	}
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
	path := filepath.Join(t.TempDir(), "events.json")
	s := New(queue.NewJSON(path), cfg)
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
	q := queue.NewJSON(path)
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
