// Command agent runs the router-side agent for the dn42 autopeer control plane.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"dn42-autopeer/internal/agent/apply"
	"dn42-autopeer/internal/agent/config"
	"dn42-autopeer/internal/agent/transport"
	"dn42-autopeer/internal/agent/worker"
	"dn42-autopeer/internal/render/wireguard"
	"dn42-autopeer/internal/tlsutil"
	"dn42-autopeer/internal/version"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(logger); err != nil {
		if errors.Is(err, context.Canceled) {
			return
		}
		logger.Error("agent exited", "err", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	configPath := flag.String("config", "agent.json", "path to the agent config file")
	showVersion := flag.Bool("version", false, "print version information and exit")
	flag.Parse()

	if *showVersion {
		_, _ = fmt.Fprintln(os.Stdout, version.String())
		return nil
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}

	commandTimeout := time.Duration(cfg.CommandTimeoutSeconds) * time.Second
	privateKey, err := loadPrivateKey(cfg.Apply.WireGuardPrivateKeyFile)
	if err != nil {
		return err
	}
	applier, err := apply.New(apply.Options{
		WireGuardDir:   cfg.Apply.WireGuardDir,
		BirdDir:        cfg.Apply.BirdDir,
		BackupDir:      cfg.Apply.BackupDir,
		StatePath:      cfg.Apply.StatePath,
		WgQuick:        cfg.Apply.WgQuickPath,
		Wg:             cfg.Apply.WgPath,
		Birdc:          cfg.Apply.BirdcPath,
		ReloadCommand:  cfg.Apply.ReloadCommand,
		CommandTimeout: commandTimeout,
	}, apply.ExecRunner{Timeout: commandTimeout})
	if err != nil {
		return err
	}

	tlsConfig, err := agentTLS(cfg)
	if err != nil {
		return err
	}

	client, err := transport.NewWithTLS(
		cfg.ControlURL,
		cfg.AgentID,
		cfg.Token,
		time.Duration(cfg.PollWaitSeconds)*time.Second,
		tlsConfig,
	)
	if err != nil {
		return err
	}

	agent, err := worker.New(worker.Options{
		Transport:  client,
		Applier:    applier,
		PrivateKey: privateKey,
		Layout: apply.Layout{
			WireGuardDir:  cfg.Apply.WireGuardDir,
			BirdConfigDir: cfg.Apply.BirdConfigDir,
			BirdPeersDir:  cfg.Apply.BirdPeersDir,
		},
		Logf: func(format string, args ...any) {
			logger.Info(fmt.Sprintf(format, args...))
		},
	})
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if cfg.AllowPlaintextControl {
		logger.Warn("plaintext control URL enabled; this is for local demos only")
	}

	logger.Info("agent started",
		"agent_id", cfg.AgentID,
		"control", cfg.ControlURL,
		"wireguard_dir", cfg.Apply.WireGuardDir,
		"bird_dir", cfg.Apply.BirdDir,
		"poll_wait_seconds", cfg.PollWaitSeconds,
		"version", version.String(),
	)

	return agent.Run(ctx)
}

// loadPrivateKey reads the node's WireGuard private key (`wg genkey` output).
func loadPrivateKey(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read wireguard private key %s: %w", path, err)
	}
	key := strings.TrimSpace(string(data))
	if !wireguard.ValidKey(key) {
		return "", fmt.Errorf("wireguard private key %s is not a valid key", path)
	}
	return key, nil
}

// agentTLS builds the optional client TLS config from agent.json.
func agentTLS(cfg config.Config) (*tls.Config, error) {
	if cfg.TLS.CAFile == "" && cfg.TLS.CertFile == "" && cfg.TLS.KeyFile == "" && cfg.TLS.ServerName == "" {
		return nil, nil
	}
	if !strings.HasPrefix(cfg.ControlURL, "https://") {
		return nil, errors.New("tls settings require an https control_url")
	}
	return tlsutil.Client(cfg.TLS.CAFile, cfg.TLS.CertFile, cfg.TLS.KeyFile, cfg.TLS.ServerName)
}
