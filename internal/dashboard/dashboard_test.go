package dashboard

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"aegis-soc/internal/queue"
	"aegis-soc/internal/testutil"
)

func TestConsole(t *testing.T) {
	q := testutil.Queue(t, filepath.Join(t.TempDir(), "events.json"))
	for _, ip := range []string{"0.0.0.0", "::", "192.0.2.1"} {
		if Mount(http.NewServeMux(), &net.TCPAddr{IP: net.ParseIP(ip), Port: 8080}, q, nil, nil) {
			t.Fatalf("mounted on %s", ip)
		}
	}
	mux := http.NewServeMux()
	if !Mount(mux, &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 8080}, q, nil, nil) {
		t.Fatal("loopback disabled")
	}
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", "http://127.0.0.1:8080"+path, nil))
		return w
	}
	if !strings.Contains(get("/api/events").Body.String(), `"events":[]`) {
		t.Fatal("expected empty array")
	}
	for _, url := range []string{"/", "/app.css", "/app.js", "/theme.js"} {
		w := get(url)
		if w.Code != 200 || w.Header().Get("Content-Security-Policy") == "" || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal(url, w.Code)
		}
	}
	for _, tc := range []struct {
		method, host, site string
		status             int
	}{
		{"GET", "example.com:8080", "", 403}, {"GET", "localhost:8080", "cross-site", 403},
		{"GET", "localhost:8080", "same-origin", 200}, {"POST", "localhost:8080", "", 405},
	} {
		r := httptest.NewRequest(tc.method, "http://"+tc.host+"/api/events", nil)
		r.Header.Set("Sec-Fetch-Site", tc.site)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Fatal(tc, w.Code)
		}
	}
	for i := 0; i < 2; i++ {
		_, err := q.Enqueue(queue.Event{Type: "test", JournalCursor: "cursor-secret", Payload: "private-evidence", Investigation: &queue.Investigation{Report: "private-report", State: "complete"}})
		if err != nil {
			t.Fatal(err)
		}
	}
	w := get("/api/events")
	var data struct {
		Events []queue.Event
		Total  int
	}
	if err := json.Unmarshal(w.Body.Bytes(), &data); err != nil || data.Total != 2 || len(data.Events) != 2 || data.Events[0].ID != 1 {
		t.Fatal(w.Body.String())
	}
	if strings.Contains(w.Body.String(), "private-") || strings.Contains(w.Body.String(), "cursor-secret") {
		t.Fatal("summary leaked detail")
	}
	detail := get("/api/events/0").Body.String()
	if !strings.Contains(detail, "private-evidence") || !strings.Contains(detail, "private-report") || strings.Contains(detail, "cursor-secret") {
		t.Fatal("incorrect detail")
	}
	if get("/api/events/99").Code != 404 || get("/api/events/bad").Code != 404 {
		t.Fatal("missing event")
	}
}
