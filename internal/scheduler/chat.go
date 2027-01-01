package scheduler

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"alya-soc/internal/host"
	"alya-soc/pkg/metrics"
)

type Progress struct {
	Host           Coverage  `json:"host"`
	CanCheck       bool      `json:"can_check"`
	ChatSession    string    `json:"chat_session"`
	Health         Health    `json:"health"`
	ManualOnly     bool      `json:"manual_only"`
	Assessment     string    `json:"assessment,omitempty"`
	Journal        string    `json:"journal"`
	JournalEntries int       `json:"journal_entries"`
	Phase          string    `json:"phase"`
	Event          *uint     `json:"event"`
	LastScan       time.Time `json:"last_scan"`
	Findings       int       `json:"findings"`
	Interval       string    `json:"interval"`
	Model          string    `json:"model"`
	Disabled       string    `json:"disabled"`
	Limit          int       `json:"limit"`
	HighRisk       bool      `json:"high_risk"`
	Remaining      int       `json:"remaining"`
}

func (s *Scheduler) phase(name string) {
	s.progressMu.Lock()
	defer s.progressMu.Unlock()
	s.progress.Phase = name
}

func (s *Scheduler) Activity() Progress {
	s.progressMu.RLock()
	p := s.progress
	if p.Assessment != "" {
		p.Phase = p.Assessment
	}
	s.progressMu.RUnlock()
	p.Health = s.Readiness(time.Now())
	c := s.cfg
	if !c.Journal {
		p.Journal = "disabled"
	} else if p.Journal == "" {
		p.Journal = "waiting"
	}
	if p.Host.TCP == "" {
		p.Host.TCP = "waiting"
	}
	if !c.TCPPressure {
		p.Host.TCP = "off"
	}
	if p.Host.Integrity == "" {
		p.Host.Integrity = "waiting"
	}
	if !c.FileIntegrity {
		p.Host.Integrity = "off"
	}
	if p.Host.Journal == "" {
		p.Host.Journal = "waiting"
	}
	if !c.HostJournal {
		p.Host.Journal = "off"
	}
	p.Interval = c.ScanInterval
	p.Model = "No model provider"
	if u, err := url.Parse(c.ModelURL); err == nil && c.HasProvider() {
		p.Model = u.Host + " · " + c.Model
	}
	p.Limit = c.Activation.RoutineLimit
	p.Remaining = s.q.Remaining(time.Now(), p.Limit)
	switch {
	case !c.Activation.Enabled:
		p.Disabled = "AI activation is disabled."
	case c.Activation.Shadow:
		p.Disabled = "Shadow mode is enabled."
	case c.ResourceMode != "normal" && c.ResourceMode != "economy":
		p.Disabled = "Resource mode pauses model requests."
	case !c.HasProvider():
		p.Disabled = "no model set up yet. pick a provider and restart ALYA to enable chat"
	}
	return p
}

type Turn struct {
	Question string `json:"question"`
	Answer   string `json:"answer"`
}

func (s *Scheduler) Chat(ctx context.Context, id uint, question string, history []Turn) (string, error) {
	return s.chat(ctx, id, question, history, "")
}
func (s *Scheduler) chat(ctx context.Context, id uint, question string, history []Turn, facts string) (string, error) {
	question = strings.TrimSpace(question)
	if question == "" || len(question) > 1000 || len(history) > 2 {
		return "", errors.New("keep it to 1,000 bytes and 2 earlier exchanges max")
	}
	for _, t := range history {
		if s.sensitive(t.Question) || s.sensitive(t.Answer) {
			return "", errors.New("there might be a key or password in your chat history. remove it first")
		}
	}
	if s.sensitive(question) {
		return "", errors.New("that looks like it contains credentials. take them out before sending")
	}
	e, err := s.q.Lookup(id)
	if err != nil {
		return "", errors.New("couldn't find that alert")
	}
	// Never add free-form webhook data or addresses to model context.
	kind := "CrowdSec notification"
	if e.Source == "host" {
		kind = "Local host observation"
		if rule, ok := host.Lookup(e.Type); ok {
			kind += ". " + rule.Summary
		}
	}
	if e.Source == "journal" {
		kind = "SSH authentication failures"
		if e.Severity == "critical" {
			kind += " followed by successful authentication"
		}
	}
	prompt := fmt.Sprintf("Assist a defensive security analyst. Explain evidence, uncertainty and safe checks in plain text. No commands, private reasoning or actions. Use only these alert facts: %s, severity %s, risk %d, decision %s, review status %s. ", kind, e.Severity, e.Risk, e.Decision, e.Status)
	action := "operator.chat.requested"
	if facts != "" {
		action = "operator.host.explain"
		prompt = "Explain this defensive monitoring snapshot and its limitations. No commands or actions. Use only these facts: " + facts
	}
	for _, turn := range history {
		prompt += "\nOperator: " + excerpt(turn.Question) + "\nAssistant: " + excerpt(turn.Answer)
	}
	prompt += "\nOperator: " + question
	return s.modelTurn(ctx, id, prompt, action, facts == "")
}

// Each agent round competes for the model independently. Release the lock
// between calls so background assessments can run while tools collect data.
func (s *Scheduler) modelTurn(ctx context.Context, id uint, prompt, action string, alert bool) (string, error) {
	if !s.modelMu.TryLock() {
		return "", errors.New("still waiting on another model call. try again in a bit")
	}
	defer s.modelMu.Unlock()
	p := s.Activity()
	if !s.q.Healthy() {
		return "", errors.New("can't access the queue. nothing sent")
	}
	if p.Disabled != "" {
		return "", errors.New(p.Disabled)
	}
	if !s.client.Ready() {
		return "", errors.New("the model call failed a few times so requests are paused")
	}
	exempt := false
	if alert {
		e, err := s.q.Lookup(id)
		if err != nil {
			return "", errors.New("couldn't find that alert")
		}
		exempt = s.HighRisk(e, time.Now())
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	now := time.Now()
	if err := s.record(action, id); err != nil {
		return "", errors.New("couldn't write the audit log. nothing sent")
	}
	if !exempt {
		ok, err := s.q.ReserveChat(id, now, p.Limit)
		if err != nil {
			return "", errors.New("couldn't save the request count. nothing sent")
		}
		if !ok {
			return "", errors.New("routine limit reached. you get more at midnight UTC")
		}
	} else {
		metrics.Inc("alya_high_risk_chats_total")
	}
	metrics.Inc("alya_model_requests_total")
	metrics.Inc("alya_chat_requests_total")
	reply, err := s.client.Investigate(ctx, prompt)
	if err != nil {
		metrics.Inc("alya_model_errors_total")
		return "", errors.New("model call failed. check your profile, endpoint and model access. failed routine calls still count toward today's limit")
	}
	if s.sensitive(reply) {
		return "", errors.New("the reply might contain sensitive info so i hid it")
	}
	return reply, nil
}

func excerpt(text string) string {
	if len(text) <= 650 {
		return text
	}
	return strings.ToValidUTF8(text[:650], "") + "…"
}
