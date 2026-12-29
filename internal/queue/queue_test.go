package queue

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "events.json")
	q := NewJSON(path)
	e := Event{Status: "pending"}
	if _, err := q.Enqueue(e); err != nil {
		t.Fatal(err)
	}
	q.path = dir // Cannot rename a file over a directory.
	if _, err := q.Enqueue(e); err == nil {
		t.Fatal("expected enqueue failure")
	}
	if err := q.UpdateStatus(0, "done"); err == nil {
		t.Fatal("expected update failure")
	}
	q.path = path
	next, err := q.Enqueue(e)
	if err != nil || next.ID != 1 {
		t.Fatal(next, err)
	}
	pending, _ := NewJSON(path).Pending(0)
	if len(pending) != 2 {
		t.Fatal(pending)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm()&0077 != 0 {
		t.Fatal(info, err)
	}
}
