package main

import (
	"context"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

const appVersion = "tsubasa-webui v1.0.1"

//go:embed web/*
var webFS embed.FS

type appConfig struct {
	Listen      string
	BoxPath     string
	ConfDir     string
	RunDir      string
	YamabikoBin string
	SidecarPath string
	ClashConfig string
	BootScript  string
}

type server struct {
	cfg          appConfig
	csrfToken    string
	allowedHosts map[string]bool
	listenPort   string
	tracker      *telemetryTracker
	sidecar      *sidecarController
	clashCache   *clashNameCache
	staticFS     fs.FS
	indexHTML    []byte
	startedAt    time.Time
}

func generateCSRFToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func newServer(cfg appConfig) (*server, error) {
	token, err := generateCSRFToken()
	if err != nil {
		return nil, fmt.Errorf("generate csrf token: %w", err)
	}
	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		return nil, fmt.Errorf("embed web fs: %w", err)
	}
	idx, err := fs.ReadFile(sub, "index.html")
	if err != nil {
		return nil, fmt.Errorf("read embedded index.html: %w", err)
	}
	allowedHosts, listenPort := buildAllowedHosts(cfg.Listen)
	return &server{
		cfg:          cfg,
		csrfToken:    token,
		allowedHosts: allowedHosts,
		listenPort:   listenPort,
		tracker:      newTelemetryTracker(),
		sidecar:      newSidecarController(cfg.SidecarPath),
		clashCache:   newClashNameCache(cfg.ClashConfig),
		staticFS:     sub,
		indexHTML:    idx,
		startedAt:    time.Now(),
	}, nil
}

func main() {
	var (
		listen      = flag.String("listen", "127.0.0.1:19300", "HTTP listen address (loopback recommended)")
		boxPath     = flag.String("box-path", "/data/adb/box_bll", "Surfing box_bll root directory")
		confDir     = flag.String("conf-dir", "", "yamabiko config directory (default: <box-path>/tsubasa)")
		runDir      = flag.String("run-dir", "", "pid/log directory (default: <box-path>/run)")
		yamabikoBin = flag.String("yamabiko-bin", "", "path to yamabiko binary (default: <box-path>/bin/yamabiko)")
		sidecarPath = flag.String("sidecar", "", "path to tsubasa-sidecar.sh (default: <box-path>/scripts/tsubasa-sidecar.sh)")
		clashConfig = flag.String("clash-config", "", "path to Surfing clash/config.yaml (default: <box-path>/clash/config.yaml)")
		bootScript  = flag.String("boot-script", "/data/adb/service.d/99-tsubasa-surfing.sh", "path to KernelSU boot script")
		showVersion = flag.Bool("version", false, "print version and exit")
	)
	flag.Parse()

	if *showVersion {
		fmt.Println(appVersion)
		return
	}

	if *confDir == "" {
		*confDir = filepath.Join(*boxPath, "tsubasa")
	}
	if *runDir == "" {
		*runDir = filepath.Join(*boxPath, "run")
	}
	if *yamabikoBin == "" {
		*yamabikoBin = filepath.Join(*boxPath, "bin", "yamabiko")
	}
	if *sidecarPath == "" {
		*sidecarPath = filepath.Join(*boxPath, "scripts", "tsubasa-sidecar.sh")
	}
	if *clashConfig == "" {
		*clashConfig = filepath.Join(*boxPath, "clash", "config.yaml")
	}

	cfg := appConfig{
		Listen:      *listen,
		BoxPath:     *boxPath,
		ConfDir:     *confDir,
		RunDir:      *runDir,
		YamabikoBin: *yamabikoBin,
		SidecarPath: *sidecarPath,
		ClashConfig: *clashConfig,
		BootScript:  *bootScript,
	}

	s, err := newServer(cfg)
	if err != nil {
		log.Fatalf("tsubasa-webui init failed: %v", err)
	}

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		log.Fatalf("tsubasa-webui listen %s failed: %v", cfg.Listen, err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Warm initial sample and keep CPU% / throughput sparklines accurate.
	go s.runSampler(ctx)

	httpSrv := &http.Server{
		Handler:           s.routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      45 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	go func() {
		log.Printf("%s listening on http://%s (conf=%s, run=%s)", appVersion, ln.Addr().String(), cfg.ConfDir, cfg.RunDir)
		if err := httpSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Fatalf("tsubasa-webui serve error: %v", err)
		}
	}()

	<-ctx.Done()
	log.Printf("tsubasa-webui shutting down...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
}

func (s *server) runSampler(ctx context.Context) {
	// Immediate first snapshot so UI has baseline deltas on first load.
	_ = s.collectOverview(false)
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = s.collectOverview(false)
		}
	}
}
