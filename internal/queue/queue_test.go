package queue

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestWriteFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "events.json")
	q, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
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
	loaded, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	pending, _ := loaded.Pending(0)
	if len(pending) != 2 {
		t.Fatal(pending)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm()&0077 != 0 {
		t.Fatal(info, err)
	}
}

func TestOpenRejectsUnsafeSnapshots(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.json")
	for _, content := range []string{"null", "[", `[{"id":2},{"id":2}]`} {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(path); err == nil {
			t.Errorf("accepted %s", content)
		}
	}
	if err := os.WriteFile(path, []byte("[]"), 0600); err != nil {
		t.Fatal(err)
	}
	link := path + ".link"
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(link); err == nil {
		t.Error("followed a queue symlink")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil {
		t.Error("opened a publicly readable queue")
	}
}

func TestDirectorySyncFailureStopsReservations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events")
	q, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = q.Enqueue(Event{Status: "pending", Decision: "flagged"}); err != nil {
		t.Fatal(err)
	}
	q.syncDir = func(dir *os.File) error {
		if dir.Name() != filepath.Dir(path) {
			t.Fatal(dir.Name())
		}
		visible, err := Open(path)
		if err != nil || visible.events[0].Investigation == nil {
			t.Fatal("sync must follow rename", err)
		}
		return syscall.EIO
	}
	now := time.Now()
	if ok, err := q.Reserve(0, now, 5000, time.Hour, time.Second); ok || !errors.Is(err, syscall.EIO) {
		t.Fatal("unsafe reservation", ok, err)
	}
	if q.Healthy() || q.events[0].Investigation == nil {
		t.Fatal("lost visible reservation or reported healthy")
	}
	if _, err := q.Enqueue(Event{}); !errors.Is(err, syscall.EIO) || len(q.events) != 1 {
		t.Fatal("subsequent write", err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := reopened.Reserve(0, now.Add(2*time.Hour), 5000, time.Hour, time.Second); ok || err != nil {
		t.Fatal("duplicate reservation", err)
	}
}

func TestLastUsableIDStaysReadable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.json")
	q, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	q.nextID = ^uint(0) - 1
	if _, err = q.Enqueue(Event{}); err != nil {
		t.Fatal(err)
	}
	q, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = q.Enqueue(Event{}); err == nil {
		t.Fatal("saved the reserved maximum ID")
	}
	if _, err = Open(path); err != nil {
		t.Fatal(err)
	}
}
