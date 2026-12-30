package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"aegis-soc/internal/queue"
	"aegis-soc/internal/testutil"
	"aegis-soc/pkg/config"
)

func TestOccupiedWebhookPreventsScan(t *testing.T) {
	var requests atomic.Int32
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer model.Close()
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()

	cfg := &config.Config{
		QueuePath:  filepath.Join(t.TempDir(), "events.json"),
		ListenAddr: "127.0.0.1:0", CrowdSecWebhookAddr: busy.Addr().String(),
		ScanDuration: time.Minute, ResourceMode: "normal", TokenBudgetPerInc: 5000,
		Protocol: "openai", ModelURL: model.URL, ModelKey: "synthetic",
		Activation: config.Activation{Enabled: true, Threshold: 80},
	}
	q := testutil.Queue(t, cfg.QueuePath)
	e, err := q.Enqueue(queue.Event{Source: "crowdsec", SrcIP: "192.0.2.1", Severity: "critical", Level: 1, Status: "pending", Risk: 90, Decision: "flagged"})
	if err != nil {
		t.Fatal(err)
	}
	initializeAccess(t, cfg.QueuePath)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := serve(ctx, cfg); !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("expected bind failure, got %v", err)
	}
	saved, err := testutil.Queue(t, cfg.QueuePath).Lookup(e.ID)
	if err != nil || saved.Investigation != nil || requests.Load() != 0 {
		t.Fatal("failed startup ran an investigation", err)
	}
	lock, err := queue.LockWriter(cfg.QueuePath)
	if err != nil {
		t.Fatal("writer lock retained", err)
	}
	lock.Close()
}
