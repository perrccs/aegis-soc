package scheduler

import (
	"context"
	"fmt"
	"log"
	"sort"
	"time"

	"aegis-soc/internal/policy"
	"aegis-soc/internal/queue"
	"aegis-soc/pkg/metrics"
)

// investigate runs serially. Send only locally derived facts, never raw
// webhook text, addresses, hostnames, usernames or journal messages.
func (s *Scheduler) investigate(ctx context.Context, events []queue.Event) {
	c := s.cfg
	if !c.Activation.Enabled || c.Activation.Shadow || c.NIMAPIKey == "" || c.TokenBudgetPerInc < 1024 ||
		(c.ResourceMode != "normal" && c.ResourceMode != "economy") {
		return
	}
	s.modelMu.Lock()
	defer s.modelMu.Unlock()
	now := time.Now()
	sort.SliceStable(events, func(i, j int) bool { return events[i].Risk > events[j].Risk })
	for _, e := range events {
		if ctx.Err() != nil || !s.client.Ready() {
			return
		}
		if e.Investigation != nil || !s.HighRisk(e, now) {
			continue
		}
		ok, err := s.q.Reserve(e.ID, time.Now(), c.TokenBudgetPerInc, c.Activation.CooldownDuration)
		if err != nil {
			log.Printf("NIM reservation failed: %v", err)
			return
		}
		if !ok {
			continue
		}
		if err := s.record("automatic.assessment.requested", e.ID); err != nil {
			log.Print("Audit unavailable")
			return
		}
		kind := "CrowdSec alert"
		if e.Source == "journal" {
			kind = "SSH authentication failures"
			if e.Severity == "critical" {
				kind += " followed by successful authentication"
			}
		}
		count := 0
		distinct := false
		for _, other := range events {
			if e.SrcIP == other.SrcIP {
				count++
				distinct = distinct || other.Type != e.Type
			}
		}
		prompt := fmt.Sprintf("Give a short defensive assessment for human review. Include uncertainty, likely benign causes and safe verification steps. No commands. Evidence: %s, severity %s, risk %d/100, %d pending events from one source, multiple scenarios: %t.", kind, e.Severity, e.Risk, count, distinct)
		s.phase("Requesting NVIDIA assessment", &e.ID)
		metrics.Inc("aegis_nim_requests_total")
		report, err := s.client.Investigate(ctx, prompt)
		if err != nil {
			metrics.Inc("aegis_nim_errors_total")
			log.Printf("NIM request failed for event %d", e.ID)
		}
		if s.sensitive(report) {
			report = ""
		}
		s.phase("Saving assessment", &e.ID)
		if err := s.q.Finish(e.ID, report); err != nil {
			log.Printf("NIM result save failed: %v", err)
			return
		}
		if report != "" {
			log.Printf("NIM report saved for event %d", e.ID)
		}
	}
}

// HighRisk uses the saved decision and current policy, never a client-supplied
// score. The same eligibility rule governs automatic and interactive requests.
func (s *Scheduler) HighRisk(e queue.Event, now time.Time) bool {
	c := s.cfg
	age := now.Sub(e.CreatedAt)
	if age < 0 || age > max(time.Hour, c.ScanDuration) || e.Status != "pending" || e.Level != 1 || e.Decision != "flagged" || e.Risk < max(80, c.Activation.Threshold) {
		return false
	}
	if e.Source != "journal" && e.Source != "crowdsec" {
		return false
	}
	return policy.New(c.Allowlist, c.MaxBanDuration).ShouldEscalate(e.SrcIP, e.Severity)
}
