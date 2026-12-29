// Package responder recommends containment actions.
package responder

import "fmt"

// Recommend suggests a containment action for an event.
func Recommend(severity string) (string, error) {
	switch severity {
	case "critical":
		return "temporary_block", nil
	case "high":
		return "monitor_and_log", nil
	default:
		return "ignore", nil
	}
}

var _ = fmt.Println
