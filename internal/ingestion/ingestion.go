// Package ingestion receives CrowdSec webhook alerts and normalizes them into events.
package ingestion

import (
	"context"
	"encoding/json"
	"log"
	"net/http"

	"aegis-soc/internal/queue"
	"aegis-soc/internal/scheduler"
	"aegis-soc/internal/policy"
)

// Server is the HTTP webhook receiver for CrowdSec alerts.
type Server struct {
	addr   string
	queue  *queue.Queue
	sched  *scheduler.Scheduler
	pol    *policy.Engine
	server *http.Server
}

// New creates an ingestion server.
func New(addr string, q *queue.Queue, s *scheduler.Scheduler, p *policy.Engine) *Server {
	return &Server{addr: addr, queue: q, sched: s, pol: p}
}

// Start begins listening for CrowdSec webhook alerts.
func (s *Server) Start(ctx context.Context) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/webhooks/crowdsec", s.handleCrowdSec)
	s.server = &http.Server{Addr: s.addr, Handler: mux}

	go func() {
		if err := s.server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("webhook server error: %v", err)
		}
	}()

	<-ctx.Done()
	return s.server.Shutdown(context.Background())
}

// Stop shuts down the HTTP server.
func (s *Server) Stop() error {
	return s.server.Close()
}

// handleCrowdSec processes incoming CrowdSec decision webhooks.
func (s *Server) handleCrowdSec(w http.ResponseWriter, r *http.Request) {
	var alert struct {
		Scenario   string `json:"scenario"`
		SourceIP   string `json:"source_ip"`
		Severity   string `json:"severity"`
		Message    string `json:"message"`
		Timestamp  string `json:"timestamp"`
	}

	if err := json.NewDecoder(r.Body).Decode(&alert); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}

	event := queue.Event{
		Source:   "crowdsec",
		Type:     alert.Scenario,
		Severity: alert.Severity,
		SrcIP:    alert.SourceIP,
		Payload:  alert.Message,
		Status:   "pending",
		Level:    0, // deterministic level 0 by default
	}

// Deterministic level-0 response: check policy before escalating
	level := 0
	if s.pol.ShouldEscalate(event.SrcIP, event.Severity) {
		level = 1
	}
	event.Level = level

	if err := s.queue.Enqueue(event); err != nil {
		http.Error(w, "enqueue failed", http.StatusInternalServerError)
		return
	}

	if level == 1 {
		s.sched.Schedule(event)
	}

	w.WriteHeader(http.StatusAccepted)
}
