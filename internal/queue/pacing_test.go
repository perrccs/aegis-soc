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
