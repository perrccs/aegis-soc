package scheduler

import (
	"context"
	"log"
	"strings"
	"time"

	"alya-soc/internal/queue"
	"alya-soc/pkg/metrics"
)

type activity struct {
	latest   uint
	count    int
	first    string
	distinct bool
	high     bool
	critical bool
}

// Scan groups pending alerts over a longer window than immediate scoring.
// Return only the latest event ID per source, keeping payloads out of logs.
func (s *Scheduler) Scan(now time.Time) map[string]uint {
	events := s.q.RecentPending(now.Add(-max(time.Hour, s.cfg.ScanDuration)))
	return findings(events)
}

func findings(events []queue.Event) map[string]uint {
	groups := make(map[string]activity)
	for _, e := range events {
		if e.Source == "host" {
			continue
		}
		g := groups[e.SrcIP]
		if g.count == 0 {
			g.first = e.Type
		}
		g.distinct = g.distinct || !strings.EqualFold(g.first, e.Type)
		g.high = g.high || e.Severity == "high"
		g.critical = g.critical || e.Severity == "critical"
		g.count++
		g.latest = max(g.latest, e.ID)
		groups[e.SrcIP] = g
	}
	result := make(map[string]uint)
	for ip, g := range groups {
		if g.critical || g.high && g.distinct || g.count >= 3 && g.distinct {
			result[ip] = g.latest
		}
	}
	return result
}

// RunScans collects local evidence before gated model requests. Repeat findings are quiet until
// another event arrives for that source or the service restarts.
func (s *Scheduler) RunScans(ctx context.Context) {
	monitorDone := make(chan struct{})
	go func() {
		defer close(monitorDone)
		s.monitor.run(ctx, s.cfg.ThreatFeed && (s.cfg.ResourceMode == "normal" || s.cfg.ResourceMode == "economy"))
	}()
	defer func() { <-monitorDone }()
	wake := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() { defer close(done); s.runAssessments(ctx, wake) }()
	defer func() { <-done }()
	ticks := time.NewTicker(s.cfg.ScanDuration)
	defer ticks.Stop()
	var previous map[string]uint
	for ctx.Err() == nil {
		s.phase("Checking queue")
		if s.cfg.Journal {
			s.phase("Reading SSH journal")
			batch, err := s.readJournal(ctx, time.Now())
			if ctx.Err() != nil {
				return
			}
			state := batch.state()
			if err != nil {
				state = "error"
				metrics.Inc("alya_journal_errors_total")
				log.Printf("SSH journal unavailable: %v", err)
			} else if state == "limit" || state == "partial" {
				metrics.Inc("alya_journal_incomplete_total")
				log.Printf("SSH journal coverage warning: %s (%d entries, %d unreadable)", state, batch.entries, batch.skipped)
			}
			s.progressMu.Lock()
			s.progress.Journal = state
			s.progress.JournalEntries = batch.entries
			s.progressMu.Unlock()
		}
		s.scanHost(ctx)
		if ctx.Err() != nil {
			return
		}
		s.scanIndicators()
		s.reviewIncidents(ctx)
		s.phase("Correlating alerts")
		events := s.q.RecentPending(time.Now().Add(-max(time.Hour, s.cfg.ScanDuration)))
		current := findings(events)
		metrics.Inc("alya_scans_total")
		for ip, id := range current {
			if old, ok := previous[ip]; ok && old == id {
				continue
			}
			metrics.Inc("alya_scan_findings_total")
			log.Printf("local scan: suspicious activity, inspect event %d", id)
		}
		previous = current

		s.progressMu.Lock()
		s.progress.Phase = "Waiting for next scan"
		s.progress.LastScan = time.Now().UTC()
		s.progress.Findings = len(current)
		s.progressMu.Unlock()
		select {
		case wake <- struct{}{}:
		default:
		}
		select {
		case <-ctx.Done():
			return
		case <-ticks.C:
		}
	}
}
