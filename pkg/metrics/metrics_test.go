package metrics

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestScrapeOrderAndValues(t *testing.T) {
	counters = make(map[string]uint64)
	Inc("z_total")
	Inc("a_total")
	Inc("a_total")
	w := httptest.NewRecorder()
	Handler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	want := "# TYPE a_total counter\na_total 2\n# TYPE z_total counter\nz_total 1\n"
	if !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") || w.Body.String() != want {
		t.Fatalf("unexpected scrape %q", w.Body.String())
	}
}

func TestProviderCounters(t *testing.T) {
	counters = make(map[string]uint64)
	Inc("aegis_model_requests_total")
	Inc("aegis_model_errors_total")
	w := httptest.NewRecorder()
	Handler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	for _, key := range []string{"model_requests", "model_errors", "nim_requests", "nim_errors"} {
		if !strings.Contains(w.Body.String(), "aegis_"+key+"_total 1\n") {
			t.Error("missing counter", key)
		}
	}
}
