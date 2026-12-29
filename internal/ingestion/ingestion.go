// Package ingestion receives CrowdSec webhook alerts and normalizes them into events.
package ingestion

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"aegis-soc/internal/guard"
	"aegis-soc/internal/policy"
	"aegis-soc/internal/queue"
	"aegis-soc/internal/scheduler"
	"aegis-soc/pkg/metrics"
)

// Server is the HTTP webhook receiver for CrowdSec alerts.
type Server struct {
	addr   string
	sched  *scheduler.Scheduler
	pol    *policy.Engine
	server *http.Server
}

// New creates an ingestion server.
func New(addr string, s *scheduler.Scheduler, p *policy.Engine) *Server {
	return &Server{addr: addr, sched: s, pol: p}
}

// Start begins listening for CrowdSec webhook alerts.
func (s *Server) Start(ctx context.Context, access *guard.Access) error {
	mux := http.NewServeMux()
	mux.Handle("/webhooks/crowdsec", access.Webhook(http.HandlerFunc(s.handleCrowdSec)))
	s.server = &http.Server{Addr: s.addr, Handler: mux, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second}

	done := make(chan error, 1)
	go func() { done <- s.server.ListenAndServe() }()
	select {
	case err := <-done:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return s.server.Shutdown(shutdown)
	}
}

// handleCrowdSec processes incoming CrowdSec decision webhooks.
func (s *Server) handleCrowdSec(w http.ResponseWriter, r *http.Request) {
	var alert struct {
		Scenario  string `json:"scenario"`
		SourceIP  string `json:"source_ip"`
		Severity  string `json:"severity"`
		Message   string `json:"message"`
		Timestamp string `json:"timestamp"`
	}

	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "POST required", 405)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		http.Error(w, "alert too large", 413)
		return
	}
	if err != nil || json.Unmarshal(body, &alert) != nil {
		http.Error(w, "invalid JSON", 400)
		return
	}
	ip, err := netip.ParseAddr(alert.SourceIP)
	alert.Scenario = strings.TrimSpace(alert.Scenario)
	if err != nil || ip.Zone() != "" || alert.Scenario == "" {
		http.Error(w, "invalid source_ip or scenario", 400)
		return
	}
	alert.SourceIP = ip.Unmap().String()
	alert.Severity = strings.ToLower(strings.TrimSpace(alert.Severity))
	switch alert.Severity {
	case "info", "low", "medium", "high", "critical":
	default:
		http.Error(w, "invalid severity", 400)
		return
	}

	event := queue.Event{
		Source:   "crowdsec",
		Type:     alert.Scenario,
		Severity: alert.Severity,
		SrcIP:    alert.SourceIP,
		Payload:  alert.Message,
		Status:   "recorded",
	}
	if s.pol.ShouldEscalate(event.SrcIP, event.Severity) {
		event.Level = 1
		event.Status = "pending"
	}
	event, err = s.sched.Enqueue(event)
	if err != nil {
		metrics.Inc("aegis_queue_errors_total")
		http.Error(w, "enqueue failed", 500)
		return
	}
	metrics.Inc("aegis_alerts_total")
	if event.Level == 1 {
		metrics.Inc("aegis_escalations_total")
		metrics.Inc("aegis_ai_" + event.Decision + "_total")
	}

	w.WriteHeader(http.StatusAccepted)
}
