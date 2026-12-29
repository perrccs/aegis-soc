// Package intel checks external reputation data (AbuseIPDB, VirusTotal).
package intel

import (
	"fmt"
)

// CheckReputation queries threat intel for an IP.
func CheckReputation(ip string) (float64, error) {
	// Stub: in production, query AbuseIPDB / VirusTotal APIs
	return 0.0, fmt.Errorf("threat intel not configured for %s", ip)
}
