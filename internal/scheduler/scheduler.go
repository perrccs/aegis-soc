// Package scheduler manages investigation scheduling with resource awareness.
package scheduler

import (
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"alya-soc/internal/guard"
	"alya-soc/internal/host"
	"alya-soc/internal/provider"
	"alya-soc/internal/queue"
	"alya-soc/pkg/config"
)

// Scheduler decides when and how to investigate queued events.
type Scheduler struct {
	watchdogPath   string
	baseline       host.Baseline
	tcp            host.TCP
	access         *guard.Access
	modelMu        sync.Mutex
	monitor        hostMonitor
	sweep          IndicatorSweep
	incidentReport string
	progressMu     sync.RWMutex
	progress       Progress
	client         *provider.Client
	q              *queue.Queue
	cfg            *config.Config
}

// New creates a scheduler.
func New(q *queue.Queue, cfg *config.Config) *Scheduler {
	var path string
	if os.Getenv("ALYA_SENSOR_WATCHDOG") == "1" {
		path = "/run/alya-watchdog/status.json"
	}
	return &Scheduler{watchdogPath: path, q: q, cfg: cfg, client: provider.NewClient(cfg.Protocol, cfg.ModelURL, cfg.ModelKey, cfg.Model)}
}

// SetAccess installs the service credentials before the worker starts.
func (s *Scheduler) SetAccess(a *guard.Access) { s.access = a }

func (s *Scheduler) record(action string, id uint) error {
	if s.access == nil {
		return nil
	}
	return s.access.Record(fmt.Sprintf("%s %d", action, id))
}

func (s *Scheduler) sensitive(value string) bool {
	return guard.Redact(value, s.cfg.ModelKey) != value || (s.access != nil && s.access.ContainsSecret(value))
}

// Enqueue preserves manual review independently of AI eligibility.
func (s *Scheduler) Enqueue(e queue.Event) (queue.Event, error) {
	if s.sensitive(e.Type) {
		e.Type = "[redacted]"
	}
	if s.sensitive(e.Payload) {
		e.Payload = "[redacted]"
	}
	saved, err := s.q.EnqueueWith(e, s.evaluate)
	if err == nil && saved.Decision == "would_activate" {
		log.Printf("shadow: would investigate event %d (risk %d, reserved %d tokens)", saved.ID, saved.Risk, saved.Reserved)
	}
	if err == nil && saved.Decision == "flagged" {
		log.Printf("local risk alert: event %d score %d", saved.ID, saved.Risk)
	}
	return saved, err
}

func (s *Scheduler) evaluate(e *queue.Event, history []queue.Event) {
	if e.Level != 1 {
		return
	}
	a := s.cfg.Activation
	if !a.Enabled {
		e.Decision = "disabled"
		return
	}

	switch e.Severity {
	case "medium":
		e.Risk = 40
	case "high":
		e.Risk = 60
	case "critical":
		e.Risk = 90
	default:
		e.Decision = "below_threshold"
		return
	}
	remaining := a.Daily
	correlated, duplicate := false, false
	today := e.CreatedAt.UTC().Truncate(24 * time.Hour)
	for i := range history {
		prev := &history[i]
		if !prev.CreatedAt.Before(today) && prev.Reserved > 0 {
			remaining -= min(remaining, prev.Reserved)
		}
		if prev.Level != 1 || prev.SrcIP != e.SrcIP {
			continue
		}
		age := e.CreatedAt.Sub(prev.CreatedAt)
		if age < 0 {
			continue
		}
		if age < a.WindowDuration && !strings.EqualFold(prev.Type, e.Type) && (e.Severity == "critical" || e.Severity == "high" || prev.Severity == "high" || prev.Severity == "critical") {
			correlated = true
		}
		// A new critical signal can break through an earlier noncritical cooldown.
		if !s.ManualOnly(*prev) && age < a.CooldownDuration && (prev.Decision == "would_activate" || prev.Decision == "flagged") && !e.BreaksCooldown(*prev) {
			duplicate = true
		}
	}
	if correlated {
		e.Risk = min(100, max(60, e.Risk)+20)
	}
	switch {
	case e.Risk < a.Threshold:
		e.Decision = "below_threshold"
	case s.cfg.ResourceMode == "offline" || s.cfg.ResourceMode == "critical":
		e.Decision = "deferred"
	case duplicate:
		e.Decision = "cooldown"
	case !a.Shadow:
		e.Decision = "flagged"
	case remaining < s.cfg.TokenBudgetPerInc:
		e.Decision = "budget_exhausted"
	default:
		e.Decision = "would_activate"
		e.Reserved = s.cfg.TokenBudgetPerInc
	}
}
