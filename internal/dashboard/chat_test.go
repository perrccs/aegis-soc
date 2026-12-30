package dashboard

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"aegis-soc/internal/queue"
	"aegis-soc/internal/scheduler"
	"aegis-soc/internal/testutil"
	"aegis-soc/pkg/config"
)

func TestChatSafetyAndBudget(t *testing.T) {
	var calls atomic.Int32
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		b, _ := io.ReadAll(r.Body)
		prompt := string(b)
		if strings.Contains(prompt, "PRIVATE_FIXTURE") || strings.Contains(prompt, "192.0.2.") || !strings.Contains(prompt, "previous question") || !strings.Contains(prompt, "check next") {
			t.Error("unexpected context")
		}
		fmt.Fprint(w, `{"choices":[{"message":{"reasoning_content":"internal","content":"<think>internal</think>Check session logs."}}]}`)
	}))
	defer model.Close()
	t.Setenv("AEGIS_PROVIDER_DIR", "off")
	c, err := config.Load("")
	if err != nil {
		t.Fatal(err)
	}
	c.Protocol, c.Model, c.ModelKey = "openai", "mock", "dummy-key"
	c.ModelURL = model.URL
	if c.Activation.RoutineLimit != 6 {
		t.Fatal("default limit")
	}
	path := filepath.Join(t.TempDir(), "q.json")
	q := testutil.Queue(t, path)
	for i := range 2 {
		score := 60 + i*20
		if _, err := q.Enqueue(queue.Event{Investigation: &queue.Investigation{State: "complete", Report: "PRIVATE_FIXTURE"}, SrcIP: "192.0.2.1", Type: "PRIVATE_FIXTURE", Payload: "PRIVATE_FIXTURE", Source: "crowdsec", Severity: "high", Level: 1, Risk: score, Decision: "flagged", Status: "pending"}); err != nil {
			t.Fatal(err)
		}
	}
	mux := http.NewServeMux()
	Mount(mux, &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 8080}, q, scheduler.New(q, c), nil)
	const origin = "http://127.0.0.1:8080"
	id := "0"
	session := "stale"
	post := func(site string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", origin+"/api/events/"+id+"/chat", strings.NewReader(`{"question":"What should I check next?","history":[{"question":"previous question","answer":"sample"}]}`))
		r.Header.Set("Origin", site)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Aegis-Chat", "1")
		r.Header.Set("X-Aegis-Session", session)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	if post("https://example.com").Code != 403 || calls.Load() != 0 {
		t.Fatal("cross-origin request accepted")
	}
	if post(origin).Code != 409 || calls.Load() != 0 {
		t.Fatal("stale tab contacted provider")
	}
	activity := httptest.NewRecorder()
	mux.ServeHTTP(activity, httptest.NewRequest("GET", origin+"/api/activity", nil))
	var state scheduler.Progress
	if json.Unmarshal(activity.Body.Bytes(), &state) != nil || state.ChatSession == "" {
		t.Fatal("missing chat session")
	}
	session = state.ChatSession
	c.Activation.Shadow = true
	if post(origin).Code == 200 || calls.Load() != 0 {
		t.Fatal("shadow mode contacted provider")
	}
	c.Activation.Shadow = false
	w := post(origin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Check session logs.") || strings.Contains(w.Body.String(), "internal") {
		t.Fatal(w.Body.String())
	}

	for range 5 {
		if post(origin).Code != 200 {
			t.Fatal("rejected routine request")
		}
	}
	if post(origin).Code == 200 || calls.Load() != 6 {
		t.Fatal("seventh routine request sent")
	}
	id = "1"
	for range 8 {
		if post(origin).Code != 200 {
			t.Fatal("high risk request blocked")
		}
	}
	if calls.Load() != 14 {
		t.Fatal(calls.Load())
	}
	if err := q.UpdateStatus(1, "reviewed"); err != nil {
		t.Fatal(err)
	}
	if post(origin).Code == 200 {
		t.Fatal("reviewed event retained exemption")
	}
	reopened := testutil.Queue(t, path)
	if reopened.Remaining(time.Now(), 6) != 0 {
		t.Fatal("limit lost on restart")
	}
	if reopened.Remaining(time.Now().Add(24*time.Hour), 6) != 6 {
		t.Fatal("UTC reset failed")
	}
}

func TestHostAssistant(t *testing.T) {
	t.Setenv("AEGIS_PROVIDER_DIR", "off")
	cfg, err := config.Load("")
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), "PRIVATE") || strings.Contains(string(b), "192.0.2.") || !strings.Contains(string(b), "1 pending level 1") {
			t.Error("host context mismatch")
		}
		fmt.Fprint(w, `{"choices":[{"message":{"content":"Review evidence."}}]}`)
	}))
	defer server.Close()
	cfg.Protocol, cfg.Model, cfg.ModelKey, cfg.ModelURL = "openai", "mock", "dummy-key", server.URL
	cfg.Activation.RoutineLimit = 1
	q := testutil.Queue(t, filepath.Join(t.TempDir(), "q.json"))
	mux := http.NewServeMux()
	Mount(mux, &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 8080}, q, scheduler.New(q, cfg), nil)
	const origin = "http://127.0.0.1:8080"
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", origin+"/api/activity", nil))
	var p scheduler.Progress
	if json.Unmarshal(w.Body.Bytes(), &p) != nil || p.ChatSession == "" {
		t.Fatal("missing session")
	}
	agentMode := false
	post := func(role, site, session string, explain bool) *httptest.ResponseRecorder {
		body := fmt.Sprintf(`{"question":"check whats happening","explain":%t,"agent":%t,"history":[{"question":"PRIVATE"}]}`, explain, agentMode)
		r := httptest.NewRequest("POST", origin+"/api/assistant", strings.NewReader(body))
		r.Header.Set("Origin", site)
		r.Header.Set("X-Aegis-Role", role)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Aegis-Chat", "1")
		r.Header.Set("X-Aegis-Session", session)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, r)
		return rec
	}
	session := p.ChatSession
	agentMode = true
	if post("viewer", origin, session, false).Code != 403 || post("operator", "https://example.org", session, false).Code != 403 || post("operator", origin, "old", false).Code != 409 || post("operator", origin, session, true).Code != 400 {
		t.Fatal("agent bypassed request checks")
	}
	stream := post("operator", origin, session, false)
	if !stream.Flushed || stream.Header().Get("Content-Type") != "application/x-ndjson" || !strings.Contains(stream.Body.String(), "requires a saved alert") || calls.Load() != 0 {
		t.Fatal("empty queue should stop before a provider call")
	}
	agentMode = false
	if post("viewer", origin, session, false).Code != 403 || post("operator", "https://example.org", session, false).Code != 403 || post("operator", origin, "old", false).Code != 409 {
		t.Fatal("invalid session accepted")
	}
	ask := func(model bool) string {
		rec := post("operator", origin, session, model)
		if rec.Code != 200 {
			t.Fatal(rec.Body.String())
		}
		return rec.Body.String()
	}
	if !strings.Contains(ask(false), "0 pending") || !strings.Contains(ask(true), "Model skipped") {
		t.Fatal("empty queue")
	}
	_, err = q.Enqueue(queue.Event{Type: "PRIVATE", Payload: "PRIVATE", SrcIP: "192.0.2.1", Status: "pending", Level: 1, Decision: "flagged", Severity: "critical", Risk: 99, Source: "crowdsec"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ask(false), "1 critical") || calls.Load() != 0 {
		t.Fatal("local check failed")
	}
	if !strings.Contains(ask(true), "Review evidence.") || !strings.Contains(ask(true), "limit reached") || calls.Load() != 1 {
		t.Fatal("host question inherited a high-risk exemption")
	}
}
