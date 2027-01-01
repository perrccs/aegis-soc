package scheduler

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Assist accepts text only as a selector. Neither prompts nor replies are commands.
func (s *Scheduler) Assist(ctx context.Context, question string, explain bool) (string, error) {
	question = strings.TrimSpace(question)
	if question == "" || len(question) > 1000 || s.sensitive(question) {
		return "", errors.New("1,000 bytes max and leave any keys or passwords out")
	}
	if s.access != nil && s.access.Record("operator.host.check") != nil {
		return "", errors.New("couldn't write the audit log so i stopped the check")
	}
	q := strings.ToLower(question)
	has := func(words ...string) bool {
		for _, word := range words {
			if strings.Contains(q, word) {
				return true
			}
		}
		return false
	}
	if !explain && (has("watchdog", "sensor status", "check sensors") || q == "sensors") {
		return sensorStatus(s.watchdogPath, time.Now()).summary() + " Container state alone cannot verify alert delivery.", nil
	}
	if !explain && has("incident", "ip list", "indicator") {
		return s.incidentSummary(), nil
	}
	if has("news", "headline", "new virus", "new malware", "threat feed") {
		s.monitor.mu.RLock()
		defer s.monitor.mu.RUnlock()
		if s.monitor.news == "" {
			return "still waiting on the first threat feed check", nil
		}
		return s.monitor.news, nil
	}
	if !explain && !has("check", "happening", "going on", "status", "alert", "ssh", "crowdsec", "update", "patch", "malware", "clamav", "virus", "vuln", "scan", "health", "summary", "host", "file", "sudo", "network", "process", "firewall", "runtime", "account") {
		return "try “check what's happening”, “security updates” or “threat news”. i can't run shell commands", nil
	}
	s.monitor.mu.RLock()
	updates := s.monitor.updates
	s.monitor.mu.RUnlock()
	if updates == "" {
		updates = "still waiting on the first maintenance check"
	}
	if !explain && (q == "security updates" || q == "check for updates") {
		return updates, nil
	}
	now := time.Now()
	pending := s.q.RecentPending(now.Add(-time.Hour))
	var ssh, flagged, critical, risk int
	var top uint
	for _, e := range pending {
		if e.Source == "journal" {
			ssh++
		}
		if e.Decision == "flagged" {
			flagged++
		}
		if e.Severity == "critical" {
			critical++
		}
		if e.Risk >= risk {
			top = e.ID
			risk = e.Risk
		}
	}
	p := s.Activity()
	last := "waiting"
	if !p.LastScan.IsZero() {
		last = stamp(p.LastScan)
	}
	noun := "alerts"
	if len(pending) == 1 {
		noun = "alert"
	}
	facts := fmt.Sprintf("Last hour · %d pending level 1 %s · %d critical · %d flagged · %d from SSH\nLast local scan: %s · SSH journal: %s · %d entries\n", len(pending), noun, critical, flagged, ssh, last, p.Journal, p.JournalEntries)
	if !p.Health.Ready {
		facts += "Monitoring warning: " + strings.Join(p.Health.Problems, " ") + "\n"
	}
	facts += s.hostSummary(now) + "\n"
	facts += s.monitor.serviceStatus(ctx)
	facts += "\n\n" + updates
	answer := "Checked " + stamp(now) + "\n" + facts
	if len(pending) > 0 {
		answer += fmt.Sprintf("\nReview alert #%d first (highest pending risk %d in the last hour).", top, risk)
	}
	if !explain {
		if p.Health.Sensors != nil && p.Health.Sensors.State == "running" {
			answer += "\n" + p.Health.Sensors.summary()
		}
		summary, _, _ := strings.Cut(s.incidentSummary(), "\nService snapshot")
		return answer + "\n\n" + summary, nil
	}
	// Reservations live on queue rows. Host questions never inherit alert exemptions.
	rows, _ := s.q.Latest(1)
	if len(rows) == 0 {
		return answer + "\nModel skipped. Routine accounting requires a saved alert.", nil
	}
	reply, err := s.chat(ctx, rows[0].ID, question, nil, facts)
	if err != nil {
		return answer + "\nModel unavailable. " + err.Error(), nil
	}
	return answer + "\n\nModel explanation\n" + reply, nil
}
