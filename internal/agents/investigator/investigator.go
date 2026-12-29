// Package investigator examines related events for a single alert.
package investigator

import (
	"aegis-soc/internal/queue"
)

// Examine performs a level-1 investigation on a single event.
func Examine(ev queue.Event) (map[string]interface{}, error) {
	findings := map[string]interface{}{
		"event_id":   ev.ID,
		"source":     ev.Source,
		"type":       ev.Type,
		"severity":   ev.Severity,
		"src_ip":     ev.SrcIP,
		"recommendation": "monitor",
	}
	return findings, nil
}
