// Package ingestion receives CrowdSec webhook alerts and normalizes them into events.
package ingestion

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"

	"aegis-soc/internal/guard"
	"aegis-soc/internal/policy"
	"aegis-soc/internal/queue"
	"aegis-soc/internal/scheduler"
	"aegis-soc/pkg/metrics"
)

// Handler accepts authenticated CrowdSec notifications.
func Handler(sched *scheduler.Scheduler, pol *policy.Engine, access *guard.Access) http.Handler {
	mux := http.NewServeMux()
	receiver := &receiver{sched: sched, pol: pol}
	mux.Handle("/webhooks/crowdsec", access.Webhook(http.HandlerFunc(receiver.handleCrowdSec)))
	return mux
}

type receiver struct {
	sched *scheduler.Scheduler
	pol   *policy.Engine
}

func (s *receiver) handleCrowdSec(w http.ResponseWriter, r *http.Request) {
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
