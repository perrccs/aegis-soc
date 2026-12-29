// Package scheduler manages investigation scheduling with resource awareness.
package scheduler

import (
	"log"

	"aegis-soc/internal/queue"
	"aegis-soc/pkg/config"
)

// Scheduler decides when and how to investigate queued events.
type Scheduler struct {
	q    *queue.Queue
	cfg  *config.Config
}

// New creates a scheduler.
func New(q *queue.Queue, cfg *config.Config) *Scheduler {
	return &Scheduler{q: q, cfg: cfg}
}

// Schedule queues an event for investigation based on resource mode.
func (s *Scheduler) Schedule(event queue.Event) {
	switch s.cfg.ResourceMode {
	case "critical", "offline":
		log.Printf("resource mode %s: deferring investigation for event %d", s.cfg.ResourceMode, event.ID)
		return
	case "economy":
		if event.Level > 1 {
			log.Printf("economy mode: downgrading event %d to level 1", event.ID)
			event.Level = 1
		}
	}

	log.Printf("scheduling event %d (level %d, source %s)", event.ID, event.Level, event.Source)
	// In production, this would push to a worker pool or Redis Streams
}
