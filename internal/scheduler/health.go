package scheduler

import "time"

// Health covers local monitoring only. Checks never contact an external service.
type Health struct {
	Ready    bool     `json:"ready"`
	Problems []string `json:"problems"`
}

// Readiness allows one missed tick and enough time for the journal command.
// Empty journal results alone cannot establish whether access is missing.
func (s *Scheduler) Readiness(now time.Time) Health {
	s.progressMu.RLock()
	p := s.progress
	s.progressMu.RUnlock()
	problems := []string{}
	switch {
	case p.LastScan.IsZero():
		problems = append(problems, "Waiting for the first local scan.")
	case now.Before(p.LastScan) || now.Sub(p.LastScan) > max(30*time.Second, 2*s.cfg.ScanDuration):
		problems = append(problems, "Local scan overdue or system clock changed.")
	}
	if s.cfg.Journal && p.Journal == "error" {
		problems = append(problems, "SSH collection failed. Check journal access and service logs.")
	}
	if !s.q.Healthy() {
		problems = append(problems, "Queue changed or a write failed. Check storage before restarting.")
	}
	if s.access != nil && !s.access.AuditHealthy() {
		problems = append(problems, "Audit log unavailable or changed. Check storage and permissions.")
	}
	return Health{Ready: len(problems) == 0, Problems: problems}
}
