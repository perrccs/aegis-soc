// Package dashboard serves the local alert explorer and investigation chat.
package dashboard

import (
	"crypto/rand"
	"embed"
	"encoding/json"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"alya-soc/internal/queue"
	"alya-soc/internal/scheduler"
	"alya-soc/internal/version"
)

//go:embed web/*
var assets embed.FS

const limit = scheduler.ReviewLimit

// Mount keeps the console off wildcard and non-loopback metrics listeners.
func Mount(mux *http.ServeMux, addr net.Addr, q *queue.Queue, sched *scheduler.Scheduler, vigil *Vigil) bool {
	tcp, ok := addr.(*net.TCPAddr)
	if !ok || !tcp.IP.IsLoopback() {
		return false
	}
	root, _ := fs.Sub(assets, "web")
	ui := http.NewServeMux()
	ui.HandleFunc("GET /-/healthy", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, "ok\n")
	})
	ui.HandleFunc("GET /-/ready", func(w http.ResponseWriter, r *http.Request) {
		result := sched.Readiness(time.Now())
		w.Header().Set("Content-Type", "application/json")
		if !result.Ready {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		json.NewEncoder(w).Encode(result)
	})
	ui.HandleFunc("POST /api/events/{id}/vigil", vigil.handoff(q))
	ui.Handle("GET /", http.FileServerFS(root))
	ui.HandleFunc("GET /api/events", func(w http.ResponseWriter, r *http.Request) {
		events, total := q.Latest(limit)
		sweep := sched.Indicators(events)
		incidents := sched.Incidents(events, sweep)
		for i := range events {
			e := &events[i]
			e.Payload = ""
			e.JournalCursor = ""
			e.Type = short(e.Type)
			if e.Investigation != nil {
				a := *e.Investigation
				a.Report = ""
				e.Investigation = &a
			}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"incidents": incidents, "indicators": sweep, "version": version.Version, "events": events, "total": total, "now": time.Now().UTC()})
	})
	ui.HandleFunc("GET /api/events/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseUint(r.PathValue("id"), 10, strconv.IntSize)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		e, err := q.Lookup(uint(id))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		e.JournalCursor = ""
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(struct {
			queue.Event
			CanSend bool `json:"can_send_vigil"`
		}{e, vigil != nil && r.Header.Get("X-Alya-Role") == "operator" && e.Status == "pending" && e.VigilState == ""})
	})
	// A stale browser tab must not replay a conversation after a provider switch.
	chatSession := rand.Text()
	ui.HandleFunc("GET /api/activity", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		p := sched.Activity()
		p.ChatSession = chatSession
		p.CanCheck = r.Header.Get("X-Alya-Role") == "operator"
		if r.Header.Get("X-Alya-Role") == "viewer" {
			p.Disabled = "Viewer access. Operator sign-in required for chat."
		}
		if raw := r.URL.Query().Get("event"); raw != "" {
			if id, err := strconv.ParseUint(raw, 10, strconv.IntSize); err == nil {
				if e, err := q.Lookup(uint(id)); err == nil {
					p.HighRisk = sched.HighRisk(e, time.Now())
					p.ManualOnly = sched.ManualOnly(e)
				}
			}
		}
		json.NewEncoder(w).Encode(p)
	})
	chat := func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") != "http://"+r.Host || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-Alya-Chat") != "1" {
			http.Error(w, "Same-origin JSON required.", 403)
			return
		}
		host := r.PathValue("id") == ""
		var id uint64
		var err error
		if host {
			if r.Header.Get("X-Alya-Role") != "operator" {
				http.Error(w, "Operator required.", 403)
				return
			}
		} else {
			id, err = strconv.ParseUint(r.PathValue("id"), 10, strconv.IntSize)
		}
		var body struct {
			Agent    bool             `json:"agent"`
			Explain  bool             `json:"explain"`
			Question string           `json:"question"`
			History  []scheduler.Turn `json:"history"`
		}
		b, readErr := io.ReadAll(http.MaxBytesReader(w, r.Body, 16384))
		if err != nil || readErr != nil || json.Unmarshal(b, &body) != nil {
			http.Error(w, "Invalid chat request.", 400)
			return
		}
		if r.Header.Get("X-Alya-Session") != chatSession {
			http.Error(w, "Service restarted. Reload before chatting.", http.StatusConflict)
			return
		}
		if body.Agent {
			if !host || body.Explain {
				http.Error(w, "Choose agent mode in main chat or a side question.", 400)
				return
			}
			w.Header().Set("Content-Type", "application/x-ndjson")
			encoder := json.NewEncoder(w)
			emit := func(step scheduler.AgentStep) error {
				if err := encoder.Encode(step); err != nil {
					return err
				}
				return http.NewResponseController(w).Flush()
			}
			if err := sched.RunAgent(r.Context(), body.Question, body.History, emit); err != nil {
				_ = emit(scheduler.AgentStep{Stage: "error", Text: err.Error()})
			}
			return
		}
		var answer string
		if host {
			answer, err = sched.Assist(r.Context(), body.Question, body.Explain)
		} else {
			answer, err = sched.Chat(r.Context(), uint(id), body.Question, body.History)
		}
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"answer": answer})
	}
	ui.HandleFunc("POST /api/events/{id}/chat", chat)
	ui.HandleFunc("POST /api/assistant", chat)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		host, port, err := net.SplitHostPort(r.Host)
		ip, _ := netip.ParseAddr(host)
		site := r.Header.Get("Sec-Fetch-Site")
		if err != nil || port != strconv.Itoa(tcp.Port) || (!ip.IsLoopback() && host != "localhost") || (site != "" && site != "none" && site != "same-origin") {
			http.Error(w, "Local access only", http.StatusForbidden)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		ui.ServeHTTP(w, r)
	})
	return true
}

func short(value string) string {
	if len(value) <= 160 {
		return value
	}
	runes := []rune(value)
	if len(runes) <= 160 {
		return value
	}
	return string(runes[:160]) + "…"
}
