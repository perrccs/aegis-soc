// Package main is the AEGIS SOC integration engine entry point.
// It ties CrowdSec webhooks, Vigil SOC Lite, NVIDIA NIM, and the
// deterministic response policy engine together on low-end hardware.
package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"aegis-soc/internal/ingestion"
	"aegis-soc/internal/scheduler"
	"aegis-soc/internal/policy"
	"aegis-soc/internal/queue"
	"aegis-soc/pkg/config"
	"aegis-soc/pkg/metrics"
)

func main() {
	cfg, err := config.Load("configs/aegis.json")
	if err != nil {
		log.Fatalf("failed to load config: %v", err)
	}

	go http.ListenAndServe(cfg.ListenAddr, metrics.Handler())

	q := queue.NewJSON(cfg.QueuePath)
	sched := scheduler.New(q, cfg)
	pol := policy.New(cfg.Allowlist, cfg.MaxBanDuration)
	ing := ingestion.New(cfg.CrowdSecWebhookAddr, q, sched, pol)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := ing.Start(ctx); err != nil {
		log.Fatalf("ingestion failed: %v", err)
	}

	<-ctx.Done()
	log.Println("shutting down aegis-soc...")
	if err := ing.Stop(); err != nil {
		log.Printf("shutdown error: %v", err)
	}
	os.Exit(0)
}
