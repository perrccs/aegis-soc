// Package dashboard serves a read-only, local alert explorer.
package dashboard

import (
	"embed"
	"encoding/json"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"aegis-soc/internal/queue"
	"aegis-soc/internal/version"
)

//go:embed web/*
var assets embed.FS

const limit = 5000

// Mount keeps the console off wildcard and non-loopback metrics listeners.
func Mount(mux *http.ServeMux, addr net.Addr, q *queue.Queue) bool {
	tcp, ok := addr.(*net.TCPAddr)
	if !ok || !tcp.IP.IsLoopback() {
		return false
	}
	root, _ := fs.Sub(assets, "web")
	ui := http.NewServeMux()
	ui.Handle("GET /", http.FileServerFS(root))
	ui.HandleFunc("GET /api/events", func(w http.ResponseWriter, r *http.Request) {
		events, total := q.Latest(limit)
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
		json.NewEncoder(w).Encode(map[string]any{"version": version.Version, "events": events, "total": total, "now": time.Now().UTC()})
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
		json.NewEncoder(w).Encode(e)
	})
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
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
