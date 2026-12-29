// Package metrics provides a minimal in-memory metrics endpoint using stdlib only.
package metrics

import (
	"fmt"
	"net/http"
	"sync"
)

// Counter tracks a single metric.
type Counter struct {
	mu   sync.Mutex
	val  int64
	name string
}

var (
	counters = make(map[string]*Counter)
	globalMu sync.Mutex
)

// Inc increments a counter by 1.
func Inc(name string) {
	globalMu.Lock()
	c, ok := counters[name]
	if !ok {
		c = &Counter{name: name}
		counters[name] = c
	}
	globalMu.Unlock()
	c.mu.Lock()
	c.val++
	c.mu.Unlock()
}

// Handler returns an HTTP handler that exposes metrics in Prometheus text format.
func Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		globalMu.Lock()
		defer globalMu.Unlock()
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		for name, c := range counters {
			c.mu.Lock()
			fmt.Fprintf(w, "# HELP %s AEGIS SOC metric\n# TYPE %s counter\n%s %d\n", name, name, name, c.val)
			c.mu.Unlock()
		}
	})
}
