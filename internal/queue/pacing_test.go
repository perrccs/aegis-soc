package queue

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestPacingSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events")
	q, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"192.0.2.1", "192.0.2.2"} {
		if _, err := q.Enqueue(Event{Status: "pending", Decision: "flagged", SrcIP: ip}); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	if ok, err := q.Reserve(0, now, 5000, time.Hour, time.Minute); !ok || err != nil {
		t.Fatal(err)
	}
	q, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := q.Reserve(1, now.Add(time.Second), 5000, time.Hour, time.Minute); ok || !errors.Is(err, ErrPaced) {
		t.Fatal("reservation ignored pacing", err)
	}
	if ok, err := q.Reserve(1, now.Add(time.Minute), 5000, time.Hour, time.Minute); !ok || err != nil {
		t.Fatal("eligible assessment was lost", err)
	}
}

func TestCriticalEscalationRespectsGlobalPacing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events")
	q, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, severity := range []string{"high", "critical", "critical", "high"} {
		if _, err := q.Enqueue(Event{Status: "pending", Decision: "flagged", SrcIP: "192.0.2.8", Severity: severity}); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	reserve := func(id uint, delay time.Duration) (bool, error) {
		return q.Reserve(id, now.Add(delay), 5000, time.Hour, 10*time.Second)
	}
	if ok, err := reserve(0, 0); !ok || err != nil {
		t.Fatal(err)
	}
	if ok, err := reserve(1, time.Second); ok || !errors.Is(err, ErrPaced) {
		t.Fatalf("critical must wait for global interval, got %v %v", ok, err)
	}
	q, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := reserve(1, 10*time.Second); !ok || err != nil {
		t.Fatalf("critical escalation blocked %v %v", ok, err)
	}
	for _, id := range []uint{1, 2, 3} {
		if ok, err := reserve(id, time.Minute); ok || err != nil {
			t.Fatalf("repeat %d allowed or deferred: %v %v", id, ok, err)
		}
	}
}
