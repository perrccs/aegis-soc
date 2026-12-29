// Package testutil provides shared test fixtures for AEGIS components.
package testutil

import (
	"testing"

	"aegis-soc/internal/queue"
)

// Queue opens a test snapshot and reports errors at the caller.
func Queue(t testing.TB, path string) *queue.Queue {
	t.Helper()
	q, err := queue.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	return q
}
