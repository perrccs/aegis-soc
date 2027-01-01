package scheduler

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"alya-soc/internal/guard"
	"alya-soc/internal/queue"
	"alya-soc/internal/testutil"
	"alya-soc/pkg/config"
)

func TestReadiness(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events")
	s := New(testutil.Queue(t, path), &config.Config{Journal: true, ScanDuration: time.Minute})
	now := time.Now()
	for _, tc := range []struct {
		name, state string
		last        time.Time
		ready       bool
	}{
		{"starting", "", time.Time{}, false},
		{"quiet", "empty", now, true},
		{"failed journal", "error", now, false},
		{"overdue", "read", now.Add(-3 * time.Minute), false},
		{"clock rollback", "read", now.Add(time.Minute), false},
		{"recent", "read", now, true},
	} {
		s.progress = Progress{Journal: tc.state, LastScan: tc.last}
		if h := s.Readiness(now); h.Ready != tc.ready {
			t.Errorf("%s: %+v", tc.name, h)
		}
	}
	access, err := guard.Open(path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer access.Close()
	s.SetAccess(access)
	if err := access.Record("test.start"); err != nil {
		t.Fatal(err)
	}
	if !s.Readiness(now).Ready {
		t.Fatal("healthy audit rejected")
	}
	if err := os.Rename(path+".audit", path+".moved"); err != nil {
		t.Fatal(err)
	}
	if s.Readiness(now).Ready || access.Record("test.write") == nil {
		t.Fatal("detached audit accepted")
	}
}

func TestQueueReplacement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events")
	q := testutil.Queue(t, path)
	s := New(q, &config.Config{ScanDuration: time.Minute})
	s.progress.LastScan = time.Now()
	if _, err := q.Enqueue(queue.Event{Status: "pending"}); err != nil {
		t.Fatal(err)
	}
	if !s.Readiness(time.Now()).Ready {
		t.Fatal("own snapshot rejected")
	}
	if err := os.WriteFile(path+".replacement", []byte("[]"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".replacement", path); err != nil {
		t.Fatal(err)
	}
	if s.Readiness(time.Now()).Ready {
		t.Fatal("replacement went undetected")
	}
	if _, err := q.Enqueue(queue.Event{}); err == nil {
		t.Fatal("overwrote replacement")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "[]" {
		t.Fatal("replacement changed", err)
	}
}

func TestIndicatorReadinessRecovers(t *testing.T) {
	dir := t.TempDir()
	s := New(testutil.Queue(t, dir+"/events"), &config.Config{IndicatorFile: dir + "/list", ScanDuration: time.Minute})
	s.progress.LastScan = time.Now()
	s.scanIndicators()
	if s.Readiness(time.Now()).Ready {
		t.Fatal("missing configured indicators reported healthy")
	}
	if err := os.WriteFile(dir+"/list", []byte("192.0.2.1"), 0600); err != nil {
		t.Fatal(err)
	}
	s.scanIndicators()
	if !s.Readiness(time.Now()).Ready {
		t.Fatal("valid list did not restore readiness")
	}
}
