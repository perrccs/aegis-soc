// Package policy determines which sources and severities qualify for review.
package policy

import "net/netip"

// Engine applies the local alert allowlist.
type Engine struct {
	allowlist map[string]bool
}

// New creates a policy engine.
func New(allowlist []string) *Engine {
	al := make(map[string]bool)
	for _, ip := range allowlist {
		al[canonical(ip)] = true
	}
	return &Engine{allowlist: al}
}

func canonical(ip string) string {
	if a, err := netip.ParseAddr(ip); err == nil {
		return a.Unmap().String()
	}
	return ip
}

// ShouldEscalate keeps routine alerts out of the investigation queue.
func (e *Engine) ShouldEscalate(srcIP, severity string) bool {
	return !e.allowlist[canonical(srcIP)] && (severity == "medium" || severity == "high" || severity == "critical")
}
