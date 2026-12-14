// Command control runs the dn42 autopeer control plane.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"dn42-autopeer/internal/auth/kioubit"
	"dn42-autopeer/internal/control/agentapi"
	"dn42-autopeer/internal/control/feed"
	"dn42-autopeer/internal/control/httpapi"
	"dn42-autopeer/internal/control/maintenance"
	"dn42-autopeer/internal/control/portal"
	"dn42-autopeer/internal/control/store"
	"dn42-autopeer/internal/desired"
	"dn42-autopeer/internal/obs"
	"dn42-autopeer/internal/registry/snapshot"
	"dn42-autopeer/internal/registry/whois"
	"dn42-autopeer/internal/tlsutil"
	"dn42-autopeer/internal/version"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(logger); err != nil {
		logger.Error("control exited", "err", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	listen := flag.String("listen", "127.0.0.1:8080", "HTTP listen address")
	databasePath := flag.String("db", "control.db", "SQLite database path")
	apiToken := flag.String("api-token", "", "admin bearer token for /api/v1 (empty disables the admin API)")

	domain := flag.String("domain", "", "public domain used to validate Kioubit tokens")
	kioubitKey := flag.String("kioubit-key", "", "Kioubit ECDSA public key (PEM)")
	kioubitLoginURL := flag.String("kioubit-login-url", "", "Kioubit login URL shown on /login")
	demoASN := flag.Int("demo-asn", 0, "enable demo login for this ASN (insecure, demo only)")
	cookieInsecure := flag.Bool("cookie-insecure", false, "allow session cookies over plain HTTP (demo only)")

	tlsCert := flag.String("tls-cert", "", "TLS certificate (enables HTTPS)")
	tlsKey := flag.String("tls-key", "", "TLS private key")
	tlsClientCA := flag.String("tls-client-ca", "", "client CA for mutual TLS (requires -tls-cert/-tls-key)")
	cleanupInterval := flag.Duration("cleanup-interval", maintenance.DefaultInterval, "expired session/challenge purge interval")

	registryRepo := flag.String("registry-repo", "", "path to the registry git mirror (enables registry facts)")
	registryRemote := flag.String("registry-remote", "", "registry git URL for clone/fetch")
	registryRef := flag.String("registry-ref", "refs/heads/master", "registry ref to fetch")
	registryPoll := flag.Duration("registry-poll", feed.DefaultInterval, "registry refresh interval")
	roaFile := flag.String("roa-file", "", "local ROA JSON dump")
	roaURL := flag.String("roa-url", "", "ROA JSON dump URL")
	whoisServer := flag.String("whois-server", "", "whois fallback server (empty disables it)")

	showVersion := flag.Bool("version", false, "print version information and exit")
	flag.Parse()

	if *showVersion {
		_, _ = fmt.Fprintln(os.Stdout, version.String())
		return nil
	}
	if *demoASN < 0 || *demoASN > 4294967295 {
		return errors.New("demo-asn must be a valid 32-bit ASN")
	}

	var serverTLS *tls.Config
	if *tlsCert != "" || *tlsKey != "" || *tlsClientCA != "" {
		tlsConfig, tlsErr := tlsutil.Server(*tlsCert, *tlsKey, *tlsClientCA)
		if tlsErr != nil {
			return tlsErr
		}
		serverTLS = tlsConfig
	}
	if serverTLS == nil {
		if host, _, splitErr := net.SplitHostPort(*listen); splitErr == nil {
			if host != "127.0.0.1" && host != "::1" && host != "localhost" {
				logger.Warn("listener is not loopback and TLS is disabled")
			}
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	database, err := store.Open(store.Options{Path: *databasePath})
	if err != nil {
		return err
	}
	defer func() { _ = database.Close() }()

	metrics := obs.New()

	cleaner, err := maintenance.New(maintenance.Options{
		Store:    database,
		Metrics:  metrics,
		Interval: *cleanupInterval,
		Logf: func(format string, args ...any) {
			logger.Info(fmt.Sprintf(format, args...))
		},
	})
	if err != nil {
		return err
	}
	go cleaner.Run(ctx)

	var facts desired.Facts
	var registryFeed *feed.Feed
	if *registryRepo != "" {
		snapshots, snapshotErr := snapshot.New(snapshot.Options{
			RepoDir: *registryRepo,
			Remote:  *registryRemote,
			Ref:     *registryRef,
		})
		if snapshotErr != nil {
			return snapshotErr
		}

		var whoisCache *whois.Cache
		if *whoisServer != "" {
			whoisCache = whois.NewCache(&whois.Client{Server: *whoisServer}, time.Hour)
		}

		registryFeed, err = feed.New(feed.Options{
			Store:    snapshots,
			ROAFile:  *roaFile,
			ROAURL:   *roaURL,
			Whois:    whoisCache,
			Interval: *registryPoll,
			Metrics:  metrics,
			Logf: func(format string, args ...any) {
				logger.Info(fmt.Sprintf(format, args...))
			},
		})
		if err != nil {
			return err
		}

		loadCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		if loadErr := registryFeed.Refresh(loadCtx); loadErr != nil {
			logger.Error("registry initial load failed; starting degraded", "err", loadErr)
		} else {
			info := registryFeed.Snapshot()
			logger.Info("registry loaded",
				"commit", info.Commit,
				"asns", info.Stats.ASNs,
				"routes", info.Stats.Routes,
				"as_sets", info.Stats.ASSets,
				"roa", registryFeed.ROAID(),
			)
		}
		cancel()
		go registryFeed.Run(ctx)
		facts = registryFeed
	} else {
		logger.Warn("registry facts disabled: set -registry-repo to enable as-set and ROA checks")
	}

	var verifier *kioubit.Verifier
	if *kioubitKey != "" {
		if *domain == "" {
			return errors.New("-domain is required with -kioubit-key")
		}
		key, keyErr := kioubit.LoadPublicKey(*kioubitKey)
		if keyErr != nil {
			return keyErr
		}
		verifier, err = kioubit.New(key, *domain, time.Minute, time.Now)
		if err != nil {
			return err
		}
	}

	agentServer, err := agentapi.New(agentapi.Options{
		Backend:      database,
		Metrics:      metrics,
		WorkDeadline: 45 * time.Second,
		Wait:         25 * time.Second,
		LeaseTTL:     75 * time.Second,
	})
	if err != nil {
		return err
	}
	go agentServer.Run(ctx)

	meta := desired.Meta{PolicyVersion: "v1"}
	if registryFeed != nil && registryFeed.Ready() {
		meta.ROAID = registryFeed.ROAID()
	}
	service, err := portal.New(portal.Options{
		Store:      database,
		Dispatcher: agentServer,
		Facts:      facts,
		Meta:       meta,
		Deadline:   45 * time.Second,
	})
	if err != nil {
		return err
	}

	userPortal, err := portal.NewUser(portal.UserOptions{
		Service:         service,
		Store:           database,
		Verifier:        verifier,
		DemoASN:         uint32(*demoASN),
		CookieSecure:    !*cookieInsecure,
		KioubitLoginURL: *kioubitLoginURL,
	})
	if err != nil {
		return err
	}

	mux := http.NewServeMux()
	agentHandler := agentServer.Handler()
	if serverTLS != nil && *tlsClientCA != "" {
		agentHandler = tlsutil.RequireClientCert(agentHandler)
	}
	mux.Handle("/api/agent/v1/", agentHandler)
	mux.Handle("/metrics", metrics.Handler())
	mux.Handle("/healthz", httpapi.New())
	if *apiToken != "" {
		api, apiErr := portal.NewAPI(service, *apiToken)
		if apiErr != nil {
			return apiErr
		}
		mux.Handle("/api/v1/", api.Handler())

		adminPage, pageErr := portal.NewAdmin(service, *apiToken)
		if pageErr != nil {
			return pageErr
		}
		mux.Handle("/admin", adminPage.Handler())
		mux.Handle("/admin/", adminPage.Handler())
		logger.Info("admin API and approval page enabled")
	} else {
		logger.Warn("admin API disabled: set -api-token to enable /api/v1 and /admin")
	}
	mux.Handle("/", userPortal.Handler())

	if verifier == nil && *demoASN == 0 {
		logger.Warn("user login disabled: set -kioubit-key/-domain or -demo-asn")
	}

	srv := &http.Server{
		Addr:              *listen,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig:         serverTLS,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("control listening",
			"addr", *listen,
			"db", *databasePath,
			"tls", serverTLS != nil,
			"version", version.String(),
		)
		if serverTLS != nil {
			errCh <- srv.ListenAndServeTLS("", "")
			return
		}
		errCh <- srv.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		logger.Info("control shutting down")
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Shutdown(shutdownCtx)
}
