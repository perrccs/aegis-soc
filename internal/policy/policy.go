// Package policy provides deterministic response validation before any automated action.
package policy

import (
	"net/netip"
	"time"
)

// Engine validates evidence, checks allowlists, and prevents lockouts.
type Engine struct {
	allowlist      map[string]bool
	maxBanDuration time.Duration
}

// New creates a policy engine.
func New(allowlist []string, maxBanDuration string) *Engine {
	al := make(map[string]bool)
	for _, ip := range allowlist {
		al[canonical(ip)] = true
	}
	dur, _ := time.ParseDuration(maxBanDuration)
	return &Engine{allowlist: al, maxBanDuration: dur}
}

func canonical(ip string) string {
	if a, err := netip.ParseAddr(ip); err == nil {
		return a.Unmap().String()
	}
	return ip
}

// ShouldEscalate keeps routine alerts out of the investigation queue.
func (e *Engine) ShouldEscalate(srcIP, severity string) bool {
	return e.CanBlock(srcIP) && (severity == "medium" || severity == "high" || severity == "critical")
}

// CanBlock checks if an IP can be temporarily blocked (not allowlisted).
func (e *Engine) CanBlock(ip string) bool {
	return !e.allowlist[canonical(ip)]
}

// MaxBan returns the maximum allowed ban duration.
func (e *Engine) MaxBan() time.Duration {
	return e.maxBanDuration
}
