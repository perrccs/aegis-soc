package scheduler

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"aegis-soc/internal/host"
	"aegis-soc/internal/queue"
	"aegis-soc/pkg/metrics"
)

type Coverage struct {
	TCP       string `json:"tcp"`
	Integrity string `json:"integrity"`
	Journal   string `json:"journal"`
	Entries   int    `json:"entries"`
	Reports   string `json:"reports"`
}

func (s *Scheduler) storeHost(f host.Finding) error {
	rule, ok := host.Lookup(f.Kind)
	if !ok || f.Count < 1 {
		return fmt.Errorf("invalid host finding")
	}
	if f.Cursor != "" && s.q.HasCursor(f.Cursor) {
		return nil
	}
	detail := fmt.Sprintf("%s Changed targets: %d.", rule.Summary, f.Count)
	if f.Kind == "tcp-pressure" {
		detail = rule.Summary
	}
	if f.Cursor != "" {
		detail = fmt.Sprintf("%s Matching journal entries in this window: %d. Overlapping windows can include earlier entries.", rule.Summary, f.Count)
	}
	risk := map[string]int{"medium": 40, "high": 60, "critical": 90}[rule.Severity]
	// Host observations have no remote IP. Keep them separate from IP policy,
	// cross-source correlation and the automatic assessment budget.
	_, err := s.q.Enqueue(queue.Event{Source: "host", Type: f.Kind, Severity: rule.Severity, Payload: detail, JournalCursor: f.Cursor, Decision: "local_review", Risk: risk, Level: 1, Status: "pending"})
	if err == nil {
		metrics.Inc("aegis_host_findings_total")
		if rule.Severity == "critical" {
			metrics.Inc("aegis_host_critical_total")
		}
	}
	return err
}

func (s *Scheduler) scanHost(ctx context.Context) {
	c := Coverage{TCP: "off", Integrity: "off", Journal: "off"}
	if s.cfg.TCPPressure {
		c.TCP = s.tcp.Sample(s.storeHost)
	}
	if s.cfg.FileIntegrity {
		s.phase("Checking system configuration")
		c.Integrity = s.baseline.Integrity(s.cfg.QueuePath, s.storeHost)
	}
	if s.cfg.HostJournal && ctx.Err() == nil {
		s.phase("Reading host security events")
		batch, err := host.Journal(ctx, time.Now().Add(-max(30*time.Minute, 2*s.cfg.ScanDuration)))
		c.Journal = batch.Status()
		c.Entries = batch.Entries
		if err != nil {
			c.Journal = "error"
		} else {
			var reports []string
			for _, f := range batch.Findings {
				if ctx.Err() != nil {
					return
				}
				if err := s.storeHost(f); err != nil {
					c.Journal = "error"
					break
				}
				switch f.Kind {
				case "runtime-alert":
					reports = append(reports, "Falco")
				case "network-alert":
					reports = append(reports, "Suricata")
				case "malware-detection":
					reports = append(reports, "ClamAV")
				}
			}
			c.Reports = strings.Join(reports, ", ")
		}
	}
	if c.Journal == "error" || c.Journal == "limit" || c.Journal == "partial" || c.Journal == "empty" || strings.Contains(c.Integrity, "unreadable") || strings.Contains(c.Integrity, "error") || c.Integrity == "unavailable" || c.TCP == "unavailable" || c.TCP == "queue error" {
		metrics.Inc("aegis_host_coverage_warnings_total")
	}
	s.progressMu.Lock()
	s.progress.Host = c
	s.progressMu.Unlock()
}

func (s *Scheduler) hostSummary(now time.Time) string {
	p := s.Activity()
	counts := map[string]int{}
	for _, event := range s.q.RecentPending(now.Add(-time.Hour)) {
		if event.Source == "host" {
			if _, ok := host.Lookup(event.Type); ok {
				counts[event.Type]++
			}
		}
	}
	var parts []string
	for name, count := range counts {
		parts = append(parts, fmt.Sprintf("%s %d", name, count))
	}
	sort.Strings(parts)
	if len(parts) == 0 {
		parts = append(parts, "none recorded")
	}
	return fmt.Sprintf("File integrity: %s · TCP pressure: %s · host journal: %s (%d entries) · pending host findings saved in the last hour: %s. Missing reports do not establish safety.", p.Host.Integrity, p.Host.TCP, p.Host.Journal, p.Host.Entries, strings.Join(parts, ", "))
}
