// Package correlator connects alerts across multiple servers.
package correlator

import (
	"aegis-soc/internal/queue"
)

// Correlate groups related events by source IP or pattern.
func Correlate(events []queue.Event) map[string][]queue.Event {
	groups := make(map[string][]queue.Event)
	for _, ev := range events {
		key := ev.SrcIP
		if key == "" {
			key = "unknown"
		}
		groups[key] = append(groups[key], ev)
	}
	return groups
}
