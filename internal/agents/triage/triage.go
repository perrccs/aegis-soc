// Package triage classifies incoming alerts by severity and type.
package triage

import (
	"aegis-soc/internal/queue"
)

// Classify assigns an investigation level to an event.
func Classify(ev queue.Event) int {
	if ev.Severity == "critical" {
		return 2
	}
	if ev.Severity == "high" {
		return 1
	}
	return 0
}
