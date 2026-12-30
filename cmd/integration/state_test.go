package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"aegis-soc/internal/guard"
	"aegis-soc/internal/testutil"
	"aegis-soc/pkg/config"
)

func initializeAccess(t *testing.T, path string) {
	t.Helper()
	access, err := guard.Open(path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer access.Close()
	if err := access.Record("service.start"); err != nil {
		t.Fatal(err)
	}
}

func TestMissingState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.json")
	if err := checkState(path, false); err != nil {
		t.Fatal(err)
	}
	q := testutil.Queue(t, path)
	if err := q.Initialize(); err != nil {
		t.Fatal(err)
	}
	initializeAccess(t, path)
	if err := checkState(path, true); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"", ".access", ".audit", ".access/webhook", ".access/operator", ".access/viewer", ".access/audit-key"} {
		file := path + suffix
		if err := os.Rename(file, file+".saved"); err != nil {
			t.Fatal(err)
		}
		if err := checkState(path, false); err == nil {
			t.Errorf("missing %s accepted", file)
		}
		if err := os.Rename(file+".saved", file); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAbsentMount(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "unmounted")
	cfg := &config.Config{RequireExistingState: true, QueuePath: filepath.Join(dir, "events.json")}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := serve(ctx, cfg); err == nil {
		t.Fatal("started without state")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("wrote to missing mount")
	}
}
