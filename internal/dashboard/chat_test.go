package dashboard

import (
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
	t.Setenv("NIM_BASE_URL", model.URL)
	t.Setenv("NIM_API_KEY", "dummy-key")
	c, err := config.Load("")
	if err != nil {
		t.Fatal(err)
	}
	c.Activation.Daily = c.TokenBudgetPerInc
	path := filepath.Join(t.TempDir(), "q.json")
	q := queue.NewJSON(path)
	for range 2 {
		if _, err := q.Enqueue(queue.Event{SrcIP: "192.0.2.1", Type: "PRIVATE_FIXTURE", Payload: "PRIVATE_FIXTURE", Source: "crowdsec", Severity: "high", Risk: 80, Decision: "flagged", Status: "pending"}); err != nil {
			t.Fatal(err)
		}
	}
	mux := http.NewServeMux()
	Mount(mux, &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 8080}, q, scheduler.New(q, c))
	const origin = "http://127.0.0.1:8080"
	post := func(site string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", origin+"/api/events/0/chat", strings.NewReader(`{"question":"What should I check next?","history":[{"question":"previous question","answer":"sample"}]}`))
		r.Header.Set("Origin", site)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Aegis-Chat", "1")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	if post("https://example.com").Code != 403 || calls.Load() != 0 {
		t.Fatal("cross-origin request accepted")
	}
	c.Activation.Shadow = true
	if post(origin).Code == 200 || calls.Load() != 0 {
		t.Fatal("shadow mode contacted provider")
	}
	c.Activation.Shadow = false
	w := post(origin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Check session logs.") || strings.Contains(w.Body.String(), "internal") {
		t.Fatal(w.Body.String())
	}
	if post(origin).Code == 200 || calls.Load() != 1 {
		t.Fatal("budget exceeded")
	}
	reopened := queue.NewJSON(path)
	if ok, err := reopened.Reserve(1, time.Now(), c.TokenBudgetPerInc, c.Activation.Daily, time.Hour); err != nil || ok {
		t.Fatal("auto worker ignored chat spending after restart")
	}
	if reopened.Remaining(time.Now().Add(24*time.Hour), c.Activation.Daily) != c.Activation.Daily {
		t.Fatal("daily reset failed")
	}
}
