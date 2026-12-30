// Command integration serves the AEGIS alert receiver and local console.
package main

import (
	"context"
	"errors"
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
	"aegis-soc/internal/guard"
	"aegis-soc/internal/ingestion"
	"aegis-soc/internal/policy"
	"aegis-soc/internal/queue"
	"aegis-soc/internal/scheduler"
	"aegis-soc/internal/version"
	"aegis-soc/pkg/config"
	"aegis-soc/pkg/metrics"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	syscall.Umask(0077)
	showVersion := flag.Bool("version", false, "print the AEGIS version and exit")
	path := flag.String("config", "configs/aegis.json", "JSON config path")
	flag.Usage = func() { fmt.Fprintln(flag.CommandLine.Output(), usage); flag.PrintDefaults() }
	flag.Parse()
	if *showVersion {
		fmt.Println("AEGIS SOC", version.Version)
		return nil
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	os.Unsetenv("NIM_API_KEY")
	os.Unsetenv("NIM_API_KEY_FILE")
	if flag.NArg() > 0 {
		return review(cfg.QueuePath, flag.Args(), os.Stdout)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return serve(ctx, cfg)
}

func serve(ctx context.Context, cfg *config.Config) error {
	if cfg.RequireExistingState {
		if err := checkState(cfg.QueuePath, true); err != nil {
			return err
		}
	}
	lock, err := queue.LockWriter(cfg.QueuePath)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := checkState(cfg.QueuePath, cfg.RequireExistingState); err != nil {
		return err
	}
	q, err := queue.Open(cfg.QueuePath)
	if err != nil {
		return err
	}

	// Bind both sockets before starting scans. A partial startup must never
	// consume a model request or advertise a console without alert delivery.
	console, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("console listener: %w", err)
	}
	defer console.Close()
	webhook, err := net.Listen("tcp", cfg.CrowdSecWebhookAddr)
	if err != nil {
		return fmt.Errorf("CrowdSec listener: %w", err)
	}
	defer webhook.Close()

	if err := q.Initialize(); err != nil {
		return fmt.Errorf("initialize queue: %w", err)
	}
	access, err := guard.Open(cfg.QueuePath, cfg.SignedWebhook)
	if err != nil {
		return fmt.Errorf("access controls: %w", err)
	}
	defer access.Close()
	vigil, err := dashboard.VigilFromEnv(access.Record)
	if err != nil {
		return err
	}
	sched := scheduler.New(q, cfg)
	sched.SetAccess(access)
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", metrics.Handler())
	if !dashboard.Mount(mux, console.Addr(), q, sched, vigil) {
		return fmt.Errorf("console requires a loopback listener")
	}
	if err := access.Record("service.start"); err != nil {
		return fmt.Errorf("start audit: %w", err)
	}

	ui := &http.Server{
		Handler:           access.Console(mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      40 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	alerts := &http.Server{
		Handler:           ingestion.Handler(sched, policy.New(cfg.Allowlist), access),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	log.Printf("Local dashboard http://%s/ · CrowdSec webhook http://%s/webhooks/crowdsec", console.Addr(), webhook.Addr())
	log.Printf("Private credentials directory: %s.access", cfg.QueuePath)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	failures := make(chan error, 2)
	go func() { failures <- ui.Serve(console) }()
	go func() { failures <- alerts.Serve(webhook) }()
	done := make(chan struct{})
	go func() { defer close(done); sched.RunScans(ctx) }()

	select {
	case <-ctx.Done():
	case err = <-failures:
	}
	cancel()
	// Drain active requests before releasing the audit file and writer lock.
	shutdown, stop := context.WithTimeout(context.Background(), 35*time.Second)
	defer stop()
	uiErr := ui.Shutdown(shutdown)
	alertsErr := alerts.Shutdown(shutdown)
	<-done
	return errors.Join(err, uiErr, alertsErr)
}
