// Package main is the AEGIS SOC integration engine entry point.
// It ties CrowdSec webhooks, Vigil SOC Lite, NVIDIA NIM, and the
// deterministic response policy engine together on low-end hardware.
package main

import (
	"context"
	"flag"
	"log"
	"net"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"aegis-soc/internal/ingestion"
	"aegis-soc/internal/policy"
	"aegis-soc/internal/queue"
	"aegis-soc/internal/scheduler"
	"aegis-soc/pkg/config"
	"aegis-soc/pkg/metrics"
)

func main() {
	path := flag.String("config", "configs/aegis.json", "JSON config path")
	flag.Parse()
	cfg, err := config.Load(*path)
	if err != nil {
		log.Fatalf("failed to load config: %v", err)
	}

	listener, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		log.Fatalf("metrics listener: %v", err)
	}
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", metrics.Handler())
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second}
	defer server.Close()
	go func() {
		if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
			log.Printf("metrics: %v", err)
		}
	}()

	q := queue.NewJSON(cfg.QueuePath)
	sched := scheduler.New(q, cfg)
	pol := policy.New(cfg.Allowlist, cfg.MaxBanDuration)
	ing := ingestion.New(cfg.CrowdSecWebhookAddr, q, sched, pol)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := ing.Start(ctx); err != nil {
		log.Fatalf("ingestion failed: %v", err)
	}

}
