package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"alya-soc/internal/queue"
	"alya-soc/internal/testutil"
)

func TestReview(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.json")
	q := testutil.Queue(t, path)
	for _, status := range []string{"pending", "recorded", "pending"} {
		if _, err := q.Enqueue(queue.Event{Type: "scenario\n\x1b[31m", Payload: "private", Status: status}); err != nil {
			t.Fatal(err)
		}
	}
	initializeAccess(t, path)
	var out bytes.Buffer
	run := func(args ...string) error { out.Reset(); return review(path, args, &out) }
	lock, err := queue.LockWriter(path)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := run("pending", "1"); err != nil || !strings.Contains(out.String(), "1 of 2") || strings.Contains(out.String(), "private") || strings.Contains(out.String(), "\x1b") {
		t.Fatal(err, out.String())
	}
	if err := run("show", "0"); err != nil || !strings.Contains(out.String(), "private") {
		t.Fatal(err, out.String())
	}
	if run("review", "0") == nil {
		t.Fatal("review while locked succeeded")
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	if err := run("review", "0"); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"review", "0"}, {"review", "1"}, {"review", "99"}, {"show", "-1"}, {"pending", "0"}, {"review"}, {"unknown"}} {
		if run(args...) == nil {
			t.Fatalf("accepted %v", args)
		}
	}
	e, err := testutil.Queue(t, path).Lookup(0)
	if err != nil || e.Status != "reviewed" || e.Payload != "private" {
		t.Fatal(e, err)
	}
	if err := run("review", "2"); err != nil {
		t.Fatal(err)
	}
	if err := run("pending"); err != nil || out.String() != "nothing pending right now\n" {
		t.Fatal(err, out.String())
	}
}
