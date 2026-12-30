package scheduler

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"aegis-soc/internal/policy"
	"aegis-soc/internal/queue"
	"aegis-soc/pkg/metrics"
)

// runAssessments coalesces scan notifications. Re-read the queue after a
// pacing delay so newly arrived urgent evidence can move ahead of old work.
func (s *Scheduler) runAssessments(ctx context.Context, wake <-chan struct{}) {
	var retry <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-wake:
		case <-retry:
		}
		retry = nil
		events := s.q.RecentPending(time.Now().Add(-max(time.Hour, s.cfg.ScanDuration)))
		paced := s.investigate(ctx, events)
		s.progressMu.Lock()
		s.progress.Assessment = ""
		s.progress.Event = nil
		if paced {
			s.progress.Assessment = "Automatic assessment queued"
			retry = time.After(s.cfg.Activation.AutomaticDuration)
		}
		s.progressMu.Unlock()
	}
}

func (s *Scheduler) assessmentPhase(phase string, id uint) {
	s.progressMu.Lock()
	defer s.progressMu.Unlock()
	s.progress.Assessment = phase
	s.progress.Event = &id
}

// ManualOnly keeps explicitly selected CrowdSec scenarios in local review.
// Critical alerts and SSH evidence always follow the normal risk policy.
func (s *Scheduler) ManualOnly(e queue.Event) bool {
	if e.Source != "crowdsec" || e.Severity == "critical" {
		return false
	}
	for _, name := range s.cfg.Activation.ManualScenarios {
		if strings.EqualFold(e.Type, name) {
			return true
		}
	}
	return false
}

// investigate runs serially. Send only locally derived facts, never raw
// webhook text, addresses, hostnames, usernames or journal messages.
func (s *Scheduler) investigate(ctx context.Context, events []queue.Event) bool {
	c := s.cfg
	if !c.Activation.Enabled || c.Activation.Shadow || !c.HasProvider() || c.TokenBudgetPerInc < 1024 ||
		(c.ResourceMode != "normal" && c.ResourceMode != "economy") {
		return false
	}
	s.modelMu.Lock()
	defer s.modelMu.Unlock()

	sort.SliceStable(events, func(i, j int) bool { return events[i].Risk > events[j].Risk })
	for _, e := range events {
		if ctx.Err() != nil || !s.client.Ready() {
			return false
		}
		if e.Investigation != nil || s.ManualOnly(e) || !s.HighRisk(e, time.Now()) {
			continue
		}
		ok, err := s.q.Reserve(e.ID, time.Now(), c.TokenBudgetPerInc, c.Activation.CooldownDuration, c.Activation.AutomaticDuration)
		if errors.Is(err, queue.ErrPaced) {
			metrics.Inc("aegis_automatic_deferred_total")
			return true
		}
		if err != nil {
			log.Printf("Model reservation failed: %v", err)
			return false
		}
		if !ok {
			continue
		}
		if err := s.record("automatic.assessment.requested", e.ID); err != nil {
			log.Print("Audit unavailable")
			return false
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
		s.assessmentPhase("Requesting model assessment", e.ID)
		metrics.Inc("aegis_model_requests_total")
		report, err := s.client.Investigate(ctx, prompt)
		if err != nil {
			metrics.Inc("aegis_model_errors_total")
			log.Printf("Model request failed for event %d", e.ID)
		}
		if s.sensitive(report) {
			report = ""
		}
		s.assessmentPhase("Saving assessment", e.ID)
		if err := s.q.Finish(e.ID, report); err != nil {
			log.Printf("Model result save failed: %v", err)
			return false
		}
		if report != "" {
			log.Printf("Model report saved for event %d", e.ID)
		}
	}
	return false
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
	return policy.New(c.Allowlist).ShouldEscalate(e.SrcIP, e.Severity)
}
