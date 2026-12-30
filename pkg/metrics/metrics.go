// Package metrics exports process-local counters in Prometheus text format.
package metrics

import (
	"fmt"
	"maps"
	"net/http"
	"slices"
	"sync"
)

var (
	mu       sync.Mutex
	counters = make(map[string]uint64)
)

// Inc increments a fixed metric name. Never include user-supplied labels.
func Inc(name string) {
	mu.Lock()
	counters[name]++
	mu.Unlock()
}

// Handler snapshots counters before writing so a slow scrape cannot stall ingestion.
func Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		snapshot := maps.Clone(counters)
		mu.Unlock()
		// Keep older dashboards working during migration.
		for _, suffix := range []string{"requests_total", "errors_total"} {
			if n, ok := snapshot["aegis_model_"+suffix]; ok {
				snapshot["aegis_nim_"+suffix] = n
			}
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		for _, name := range slices.Sorted(maps.Keys(snapshot)) {
			fmt.Fprintf(w, "# TYPE %s counter\n%s %d\n", name, name, snapshot[name])
		}
	})
}
