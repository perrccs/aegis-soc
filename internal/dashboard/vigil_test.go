package dashboard

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"aegis-soc/internal/queue"
	"aegis-soc/internal/testutil"
)

const fakeVigil = "vgl_api_synthetic_test_only"

func testVigil(t *testing.T, origin string) *Vigil {
	t.Helper()
	p := t.TempDir() + "/token"
	if err := os.WriteFile(p, []byte(fakeVigil), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AEGIS_VIGIL_URL", origin)
	t.Setenv("AEGIS_VIGIL_TOKEN_FILE", p)
	t.Setenv("AEGIS_VIGIL_READER", "person-1")
	v, err := VigilFromEnv(func(string) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestVigilOrigin(t *testing.T) {
	testVigil(t, "https://vigil.example")
	for _, u := range []string{"http://example.com", "https://evil@vigil.example", "https://example.com/a", "https://example.com?x", "http://localhost"} {
		t.Setenv("AEGIS_VIGIL_URL", u)
		if _, err := VigilFromEnv(nil); err == nil {
			t.Fatal(u)
		}
	}
	t.Setenv("AEGIS_VIGIL_URL", "https://example.com")
	if err := os.WriteFile(os.Getenv("AEGIS_VIGIL_TOKEN_FILE"), []byte("nvapi-synthetic-key"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := VigilFromEnv(nil); err == nil {
		t.Fatal("accepted NVIDIA key")
	}
}

func TestVigilHandoff(t *testing.T) {
	var count atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		if r.URL.Path != "/api/v1/cases" || r.Method != "POST" || r.Header.Get("Authorization") != "Bearer "+fakeVigil {
			t.Error("wrong endpoint or credentials")
		}
		var m map[string]any
		if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
			t.Error(err)
		}
		b, _ := json.Marshal(m)
		if len(m) != 7 || m["restricted"] != true || m["priority"] != "high" || !strings.Contains(string(b), `"readers":["person-1"]`) || !strings.Contains(string(b), `"finding_ids":[]`) || strings.Contains(string(b), "private") {
			t.Error("bad case payload")
		}
		fmt.Fprint(w, `{"case_id":"case-2026-01-01-abcdef01","restricted":true,"readers":["person-1"]}`)
	}))
	defer srv.Close()
	v := testVigil(t, srv.URL)
	path := t.TempDir() + "/events"
	q := testutil.Queue(t, path)
	e, err := q.Enqueue(queue.Event{Status: "pending", Payload: "private", SrcIP: "private", Type: "private", Risk: 90})
	if err != nil {
		t.Fatal(err)
	}
	const origin = "http://127.0.0.1:8080"
	post := func(q *queue.Queue, role, site string, created time.Time) int {
		mux := http.NewServeMux()
		Mount(mux, &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 8080}, q, nil, v)
		req := httptest.NewRequest("POST", origin+"/api/events/0/vigil", strings.NewReader(fmt.Sprintf(`{"confirm":true,"created_at":%q}`, created.Format(time.RFC3339Nano))))
		req.Header.Set("Origin", site)
		req.Header.Set("X-Aegis-Role", role)
		req.Header.Set("X-Aegis-Vigil", "1")
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		return w.Code
	}
	if post(q, "viewer", origin, e.CreatedAt) != 403 || post(q, "operator", "https://evil.example", e.CreatedAt) != 403 || post(q, "operator", origin, time.Unix(1, 0)) != 409 || count.Load() != 0 {
		t.Fatal("authorization or stale request")
	}
	results := make(chan int, 2)
	for range 2 {
		go func() { results <- post(q, "operator", origin, e.CreatedAt) }()
	}
	if a, b := <-results, <-results; !(a == 200 && b == 409 || a == 409 && b == 200) {
		t.Fatal(a, b)
	}
	q2 := testutil.Queue(t, path)
	got, _ := q2.Lookup(e.ID)
	if got.VigilCase != "case-2026-01-01-abcdef01" || post(q2, "operator", origin, e.CreatedAt) != 409 || count.Load() != 1 {
		t.Fatal("lost or duplicated case")
	}
}

func TestVigilUnconfirmed(t *testing.T) {
	for _, code := range []int{200, 307, 403, 500} {
		var count atomic.Int32
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			count.Add(1)
			w.Header().Set("Location", "/other")
			w.WriteHeader(code)
			fmt.Fprint(w, `{"case_id":"case-2026-01-01-abcdef01","restricted":false}`)
		}))
		v := testVigil(t, s.URL)
		id, rejected := v.create(t.Context(), queue.Event{})
		s.Close()
		if count.Load() != 1 || id != "" || rejected != (code == 403) {
			t.Fatal(code)
		}
	}
	path := t.TempDir() + "/queue"
	q := testutil.Queue(t, path)
	e, _ := q.Enqueue(queue.Event{Status: "pending"})
	if _, err := q.ChangeVigil(e.ID, e.CreatedAt, "reserved", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := testutil.Queue(t, path).ChangeVigil(e.ID, e.CreatedAt, "reserved", ""); err == nil {
		t.Fatal("duplicate after crash")
	}
}
