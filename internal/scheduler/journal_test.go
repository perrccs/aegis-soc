package scheduler

import (
	"strings"
	"testing"
)

func TestJournalCoverage(t *testing.T) {
	const row = `{"__CURSOR":"1","MESSAGE":"Connection closed"}` + "\n"
	for _, tc := range []struct {
		input, state string
		entries      int
	}{
		{"", "empty", 0},
		{row, "read", 1},
		{row + "invalid\n", "partial", 2},
		{strings.Repeat(row, journalLimit), "limit", journalLimit},
	} {
		batch, err := journalAlerts(strings.NewReader(tc.input))
		if err != nil || batch.state() != tc.state || batch.entries != tc.entries || len(batch.events) != 0 {
			t.Errorf("want %s, got %s with %d entries: %v", tc.state, batch.state(), batch.entries, err)
		}
	}
}
