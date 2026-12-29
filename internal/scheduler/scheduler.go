// Package scheduler manages investigation scheduling with resource awareness.
package scheduler

import (
	"log"
	"strings"
	"time"

	"aegis-soc/internal/queue"
	"aegis-soc/pkg/config"
)

// Scheduler decides when and how to investigate queued events.
type Scheduler struct {
	q   *queue.Queue
	cfg *config.Config
}

// New creates a scheduler.
func New(q *queue.Queue, cfg *config.Config) *Scheduler {
	return &Scheduler{q: q, cfg: cfg}
}

// Enqueue preserves manual review independently of AI eligibility.
func (s *Scheduler) Enqueue(e queue.Event) (queue.Event, error) {
	saved, err := s.q.EnqueueWith(e, s.evaluate)
	if err == nil && saved.Decision == "would_activate" {
		log.Printf("shadow: would investigate event %d (risk %d, reserved %d tokens)", saved.ID, saved.Risk, saved.Reserved)
	}
	return saved, err
}

func (s *Scheduler) evaluate(e *queue.Event, history []queue.Event) {
	if e.Level != 1 {
		return
	}
	a := s.cfg.Activation
	if !a.Enabled || !a.Shadow {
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
		if age < a.WindowDuration && !strings.EqualFold(prev.Type, e.Type) && (e.Severity == "high" || prev.Severity == "high" || prev.Severity == "critical") {
			correlated = true
		}
		// A new critical signal can break through an earlier noncritical cooldown.
		if age < a.CooldownDuration && prev.Decision == "would_activate" && (e.Severity != "critical" || prev.Severity == "critical") {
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
	case remaining < s.cfg.TokenBudgetPerInc:
		e.Decision = "budget_exhausted"
	default:
		e.Decision = "would_activate"
		e.Reserved = s.cfg.TokenBudgetPerInc
	}
}
