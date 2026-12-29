// Package policy provides deterministic response validation before any automated action.
package policy

import (
	"time"
)

// Engine validates evidence, checks allowlists, and prevents lockouts.
type Engine struct {
	allowlist       map[string]bool
	maxBanDuration  time.Duration
}

// New creates a policy engine.
func New(allowlist []string, maxBanDuration string) *Engine {
	al := make(map[string]bool)
	for _, ip := range allowlist {
		al[ip] = true
	}
	dur, _ := time.ParseDuration(maxBanDuration)
	return &Engine{allowlist: al, maxBanDuration: dur}
}

// ShouldEscalate determines if an event needs AI investigation (level 1+).
func (e *Engine) ShouldEscalate(srcIP, severity string) bool {
	if e.allowlist[srcIP] {
		return false
	}
	if severity == "critical" {
		return true
	}
	return true
}

// CanBlock checks if an IP can be temporarily blocked (not allowlisted).
func (e *Engine) CanBlock(ip string) bool {
	return !e.allowlist[ip]
}

// MaxBan returns the maximum allowed ban duration.
func (e *Engine) MaxBan() time.Duration {
	return e.maxBanDuration
}
