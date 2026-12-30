package scheduler

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"aegis-soc/internal/queue"
	"aegis-soc/internal/testutil"
	"aegis-soc/pkg/config"
)

func agentFixture(t *testing.T, limit int, replies ...string) (*Scheduler, *atomic.Int32) {
	t.Helper()
	calls := new(atomic.Int32)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := int(calls.Add(1)) - 1
		if i >= len(replies) {
			t.Error("unexpected model request")
			w.WriteHeader(500)
			return
		}
		data, _ := io.ReadAll(r.Body)
		prompt := string(data)
		for _, secret := range []string{"PRIVATE", "192.0.2.", "dummy-key", "SECRET_FEED"} {
			if strings.Contains(prompt, secret) {
				t.Error("untrusted field or credential in prompt")
			}
		}
		if i > 0 && !strings.Contains(prompt, "Observation alerts:") {
			t.Error("missing observation")
		}
		if i == 2 && !strings.Contains(prompt, "Observation trend:") {
			t.Error("missing follow-up observation")
		}
		json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": replies[i]}}}})
	}))
	t.Cleanup(server.Close)
	t.Setenv("AEGIS_PROVIDER_DIR", "off")
	c, err := config.Load("")
	if err != nil {
		t.Fatal(err)
	}
	c.Protocol, c.Model, c.ModelKey, c.ModelURL = "openai", "test", "dummy-key", server.URL
	c.Activation.RoutineLimit = limit
	q := testutil.Queue(t, filepath.Join(t.TempDir(), "queue"))
	_, err = q.Enqueue(queue.Event{Level: 1, Status: "pending", Type: "PRIVATE", Payload: "PRIVATE", SrcIP: "192.0.2.1", Source: "crowdsec", Risk: 99, Severity: "critical", Decision: "flagged"})
	if err != nil {
		t.Fatal(err)
	}
	s := New(q, c)
	s.monitor.news = "SECRET_FEED"
	return s, calls
}

func TestAgentReview(t *testing.T) {
	s, calls := agentFixture(t, 3, `["alerts","monitoring"]`, `["trend"]`, `{"answer":"Inspect the alert."}`)
	var steps []AgentStep
	emit := func(step AgentStep) error { steps = append(steps, step); return nil }
	err := s.RunAgent(t.Context(), "compare the hours", nil, emit)
	if err != nil {
		t.Fatal(err)
	}
	if len(steps) == 0 || steps[len(steps)-1] != (AgentStep{"answer", "Inspect the alert."}) {
		t.Fatal(steps)
	}
	n := 0
	for _, step := range steps {
		if step.Stage == "observation" {
			n++
		}
		if strings.Contains(step.Text, "PRIVATE") || strings.Contains(step.Text, "192.0.2.") {
			t.Fatal("raw data in stream")
		}
	}
	if n != 3 || calls.Load() != 3 || s.q.Remaining(time.Now(), 3) != 0 {
		t.Fatal("missing steps or incorrect accounting")
	}
	if err := s.RunAgent(t.Context(), "again", nil, emit); err == nil || calls.Load() != 3 {
		t.Fatal("inherited high-risk exemption")
	}
}

func TestAgentRejectsInvalidBatch(t *testing.T) {
	for _, raw := range []string{`["services","shell"]`, `["services","services"]`, `["news"]`, `["alerts","trend","maintenance","services"]`, `[{"name":"alerts","args":"x"}]`, `{"answer":"all clear"}`, `[]`, "plain text"} {
		t.Run(raw, func(t *testing.T) {
			s, calls := agentFixture(t, 6, raw)
			err := s.RunAgent(t.Context(), "check", nil, func(step AgentStep) error {
				if step.Stage != "progress" || strings.HasPrefix(step.Text, "Checking") {
					t.Fatal("started an invalid batch")
				}
				return nil
			})
			if err == nil || calls.Load() != 1 || s.q.Remaining(time.Now(), 6) != 5 {
				t.Fatal("invalid plan was accepted or retried")
			}
		})
	}
}

func TestAgentStopsAndFilters(t *testing.T) {
	s, calls := agentFixture(t, 6, `["alerts"]`)
	for _, history := range [][]Turn{{{Answer: "dummy-key"}}, {{}, {}, {}}} {
		if s.RunAgent(t.Context(), "check", history, func(AgentStep) error { return nil }) == nil {
			t.Fatal("unsafe history accepted")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	err := s.RunAgent(ctx, "check", nil, func(step AgentStep) error {
		if step.Stage == "observation" {
			cancel()
		}
		return nil
	})
	if err == nil || calls.Load() != 1 || s.q.Remaining(time.Now(), 6) != 5 {
		t.Fatal("cancelled review continued")
	}
}

func TestAgentTwoRequestCeiling(t *testing.T) {
	s, calls := agentFixture(t, 2, `["alerts"]`, `["trend"]`)
	err := s.RunAgent(t.Context(), "check", nil, func(AgentStep) error { return nil })
	if err == nil || calls.Load() != 2 {
		t.Fatal("allowed an extra tool round")
	}
}
