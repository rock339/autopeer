// Package cli implements the command entry points shared by the dn42-autopeer
// binaries: the control plane (serve), the router agent and the helper CLI.
package cli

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
	"strings"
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
	"dn42-autopeer/internal/mail"
	"dn42-autopeer/internal/obs"
	"dn42-autopeer/internal/registry/snapshot"
	"dn42-autopeer/internal/registry/whois"
	"dn42-autopeer/internal/tlsutil"
	"dn42-autopeer/internal/version"
)

// RunControl starts the control plane. It blocks until the process is
// signalled or the listener fails.
func RunControl(args []string, logger *slog.Logger) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	listen := fs.String("listen", "127.0.0.1:8080", "HTTP listen address")
	databasePath := fs.String("db", "control.db", "SQLite database path")
	apiToken := fs.String("api-token", "", "legacy static bearer token for /api/v1 (optional)")
	bootstrapAdmin := fs.String("bootstrap-admin", "", "create this admin on first start, as user:password (one-shot)")

	domain := fs.String("domain", "", "public domain used to validate Kioubit tokens")
	kioubitKey := fs.String("kioubit-key", "", "Kioubit ECDSA public key (PEM)")
	kioubitLoginURL := fs.String("kioubit-login-url", "", "Kioubit login URL shown on /login")
	demoASN := fs.Int("demo-asn", 0, "enable demo login for this ASN (insecure, demo only)")
	cookieInsecure := fs.Bool("cookie-insecure", false, "allow session cookies over plain HTTP (demo only)")
	cookieSecure := fs.Bool("cookie-secure", false, "force the Secure flag on session cookies")

	tlsCert := fs.String("tls-cert", "", "TLS certificate (enables HTTPS)")
	tlsKey := fs.String("tls-key", "", "TLS private key")
	tlsClientCA := fs.String("tls-client-ca", "", "client CA for mutual TLS (requires -tls-cert/-tls-key)")
	cleanupInterval := fs.Duration("cleanup-interval", maintenance.DefaultInterval, "expired session/challenge purge interval")

	registryRepo := fs.String("registry-repo", "", "path to the registry git mirror (enables registry facts)")
	registryRemote := fs.String("registry-remote", "", "registry git URL for clone/fetch")
	registryRef := fs.String("registry-ref", "refs/heads/master", "registry ref to fetch")
	registryPoll := fs.Duration("registry-poll", feed.DefaultInterval, "registry refresh interval")
	roaFile := fs.String("roa-file", "", "local ROA JSON dump")
	roaURL := fs.String("roa-url", "", "ROA JSON dump URL")
	whoisServer := fs.String("whois-server", "", "whois fallback server (empty disables it)")

	showVersion := fs.Bool("version", false, "print version information and exit")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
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

	cookieIsSecure := serverTLS != nil || *cookieSecure
	if *cookieInsecure {
		cookieIsSecure = false
	}
	if !cookieIsSecure {
		logger.Warn("session cookies are not marked Secure; terminate TLS in front of this listener for production")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	database, err := store.Open(store.Options{Path: *databasePath})
	if err != nil {
		return err
	}
	defer func() { _ = database.Close() }()

	if err := bootstrapAdministrator(ctx, database, *bootstrapAdmin, logger); err != nil {
		return err
	}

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
		Mailer: mail.LogSender{Logf: func(format string, args ...any) {
			logger.Info(fmt.Sprintf(format, args...))
		}},
	})
	if err != nil {
		return err
	}

	userPortal, err := portal.NewUser(portal.UserOptions{
		Service:         service,
		Store:           database,
		Verifier:        verifier,
		DemoASN:         uint32(*demoASN),
		CookieSecure:    cookieIsSecure,
		KioubitLoginURL: *kioubitLoginURL,
	})
	if err != nil {
		return err
	}

	api, err := portal.NewAPI(service, *apiToken)
	if err != nil {
		return err
	}
	adminConsole, err := portal.NewAdmin(service, *apiToken)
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
	mux.Handle("/api/v1/", api.Handler())
	mux.Handle("/api/auth/", api.Handler())
	mux.Handle("/admin", adminConsole.Handler())
	mux.Handle("/admin/", adminConsole.Handler())
	mux.Handle("/", userPortal.Handler())

	handler := portal.SetupGate(database, mux)

	srv := &http.Server{
		Addr:              *listen,
		Handler:           handler,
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

// bootstrapAdministrator creates the first administrator from the one-shot
// flag. It is a no-op once any account exists.
func bootstrapAdministrator(ctx context.Context, database *store.DB, spec string, logger *slog.Logger) error {
	if strings.TrimSpace(spec) == "" {
		return nil
	}
	username, password, found := strings.Cut(spec, ":")
	if !found || strings.TrimSpace(username) == "" || password == "" {
		return errors.New("-bootstrap-admin must be user:password")
	}
	count, err := database.CountUsers(ctx)
	if err != nil {
		return err
	}
	if count > 0 {
		logger.Warn("bootstrap administrator ignored: accounts already exist")
		return nil
	}
	user, err := database.CreateUser(ctx, store.NewUser{
		Username: username,
		Password: password,
		Role:     store.RoleAdmin,
	})
	if err != nil {
		return fmt.Errorf("bootstrap administrator: %w", err)
	}
	_ = database.AppendAudit(ctx, store.AuditEntry{
		ActorLabel: user.Username,
		Action:     store.AuditBootstrap,
		TargetType: "user",
		TargetID:   user.ID,
		Detail:     "created from -bootstrap-admin",
	})
	logger.Info("bootstrap administrator created", "username", user.Username)
	return nil
}

// Usage is the top-level command list printed by `autopeer help`.
func Usage() string {
	return `dn42-autopeer — dn42 自动对等控制面与路由器 agent

用法:
  autopeer [serve] [flags]   启动控制面（默认命令）
  autopeer agent [flags]     启动路由器 agent
  autopeer version           打印版本
  autopeer help              显示本帮助

首次启动: 打开 http://127.0.0.1:8080/ 完成管理员初始化，
或用 -bootstrap-admin user:password 在首次启动时创建管理员。

示例:
  autopeer serve -listen 127.0.0.1:8080 -db ./control.db
  autopeer serve -listen 0.0.0.0:8080 -bootstrap-admin admin:changeme-please
  autopeer agent -config /etc/dn42/agent.json
`
}
