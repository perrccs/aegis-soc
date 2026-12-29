// Package main is the AEGIS SOC integration engine entry point.
// It ties CrowdSec webhooks, Vigil SOC Lite, NVIDIA NIM, and the
// deterministic response policy engine together on low-end hardware.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"aegis-soc/internal/dashboard"
	"aegis-soc/internal/ingestion"
	"aegis-soc/internal/policy"
	"aegis-soc/internal/queue"
	"aegis-soc/internal/scheduler"
	"aegis-soc/internal/version"
	"aegis-soc/pkg/config"
	"aegis-soc/pkg/metrics"
)

func main() {
	showVersion := flag.Bool("version", false, "print the AEGIS version and exit")
	path := flag.String("config", "configs/aegis.json", "JSON config path")
	flag.Usage = func() { log.Print(usage); flag.PrintDefaults() }
	flag.Parse()
	if *showVersion {
		fmt.Println("AEGIS SOC", version.Version)
		return
	}
	cfg, err := config.Load(*path)
	if err != nil {
		log.Fatalf("failed to load config: %v", err)
	}

	if flag.NArg() > 0 {
		if err := review(cfg.QueuePath, flag.Args(), os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	lock, err := queue.LockWriter(cfg.QueuePath)
	if err != nil {
		log.Fatal(err)
	}
	defer lock.Close()

	listener, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		log.Fatalf("metrics listener: %v", err)
	}
	q := queue.NewJSON(cfg.QueuePath)
	sched := scheduler.New(q, cfg)
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", metrics.Handler())
	if dashboard.Mount(mux, listener.Addr(), q, sched) {
		log.Printf("Local dashboard http://%s/", listener.Addr())
	}
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 40 * time.Second, IdleTimeout: 30 * time.Second}
	defer server.Close()
	go func() {
		if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
			log.Printf("metrics: %v", err)
		}
	}()

	pol := policy.New(cfg.Allowlist, cfg.MaxBanDuration)
	ing := ingestion.New(cfg.CrowdSecWebhookAddr, sched, pol)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	done := make(chan struct{})
	go func() { defer close(done); sched.RunScans(ctx) }()

	err = ing.Start(ctx)
	stop()
	<-done
	if err != nil {
		log.Fatalf("ingestion failed: %v", err)
	}

}
