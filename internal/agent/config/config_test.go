package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"dn42-autopeer/internal/agent/config"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

const validConfig = `{
	"agent_id": "sin1",
	"control_url": "wss://control.example.net/api/agent",
	"token": "secret-token",
	"data_dir": "/var/lib/dn42-agent",
	"apply": {
		"wireguard_dir": "/etc/wireguard",
		"bird_dir": "/etc/bird/dn42"
	}
}`

func TestLoadValidAppliesDefaults(t *testing.T) {
	cfg, err := config.Load(writeConfig(t, validConfig))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if cfg.AgentID != "sin1" || cfg.Token != "secret-token" {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	if cfg.PollWaitSeconds != config.DefaultPollWaitSeconds {
		t.Fatalf("poll wait = %d", cfg.PollWaitSeconds)
	}
	if cfg.CommandTimeoutSeconds != config.DefaultCommandTimeoutSeconds {
		t.Fatalf("command timeout = %d", cfg.CommandTimeoutSeconds)
	}
	if cfg.Apply.BirdConfigDir != "/etc/bird/dn42" {
		t.Fatalf("bird config dir = %q", cfg.Apply.BirdConfigDir)
	}
	if cfg.Apply.BirdPeersDir != "/etc/bird/dn42/peers" {
		t.Fatalf("bird peers dir = %q", cfg.Apply.BirdPeersDir)
	}
	if cfg.Apply.StatePath != "/var/lib/dn42-agent/state.json" {
		t.Fatalf("state path = %q", cfg.Apply.StatePath)
	}
	if cfg.Apply.BackupDir != "/var/lib/dn42-agent/backup" {
		t.Fatalf("backup dir = %q", cfg.Apply.BackupDir)
	}
	if cfg.Apply.WireGuardPrivateKeyFile != "/var/lib/dn42-agent/wireguard.key" {
		t.Fatalf("private key file = %q", cfg.Apply.WireGuardPrivateKeyFile)
	}
	if strings.Join(cfg.Apply.ReloadCommand, " ") != "birdc configure" {
		t.Fatalf("reload command = %v", cfg.Apply.ReloadCommand)
	}
}

func TestLoadRejectsMissingFields(t *testing.T) {
	path := writeConfig(t, `{"agent_id": ""}`)

	_, err := config.Load(path)
	if err == nil {
		t.Fatal("expected error for empty config")
	}
	for _, want := range []string{"agent_id", "control_url", "token", "data_dir", "wireguard_dir", "bird_dir"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}

func TestLoadRejectsPlaintextControlURL(t *testing.T) {
	path := writeConfig(t, `{
		"agent_id": "sin1",
		"control_url": "http://control.example.net/api/agent",
		"token": "t",
		"data_dir": "/tmp/agent",
		"apply": {"wireguard_dir": "/etc/wireguard", "bird_dir": "/etc/bird/dn42"}
	}`)

	_, err := config.Load(path)
	if err == nil || !strings.Contains(err.Error(), "TLS") {
		t.Fatalf("want TLS error, got %v", err)
	}
}

func TestLoadAllowsPlaintextForDemo(t *testing.T) {
	path := writeConfig(t, `{
		"agent_id": "sin1",
		"control_url": "http://127.0.0.1:18080",
		"token": "t",
		"data_dir": "/tmp/agent",
		"allow_plaintext_control": true,
		"apply": {"wireguard_dir": "/etc/wireguard", "bird_dir": "/etc/bird/dn42"}
	}`)

	if _, err := config.Load(path); err != nil {
		t.Fatalf("Load: %v", err)
	}
}

func TestLoadRejectsUnknownField(t *testing.T) {
	path := writeConfig(t, `{
		"agent_id": "sin1",
		"control_url": "wss://control.example.net/api/agent",
		"token": "t",
		"data_dir": "/tmp/agent",
		"typo_field": true,
		"apply": {"wireguard_dir": "/etc/wireguard", "bird_dir": "/etc/bird/dn42"}
	}`)

	_, err := config.Load(path)
	if err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("want unknown field error, got %v", err)
	}
}

func TestLoadRejectsRelativePaths(t *testing.T) {
	path := writeConfig(t, `{
		"agent_id": "sin1",
		"control_url": "wss://control.example.net/api/agent",
		"token": "t",
		"data_dir": "/tmp/agent",
		"apply": {"wireguard_dir": "wireguard", "bird_dir": "/etc/bird/dn42"}
	}`)

	_, err := config.Load(path)
	if err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Fatalf("want absolute path error, got %v", err)
	}
}

func TestLoadRejectsPeersDirOutsideBirdDir(t *testing.T) {
	path := writeConfig(t, `{
		"agent_id": "sin1",
		"control_url": "wss://control.example.net/api/agent",
		"token": "t",
		"data_dir": "/tmp/agent",
		"apply": {
			"wireguard_dir": "/etc/wireguard",
			"bird_dir": "/etc/bird/dn42",
			"bird_peers_dir": "/tmp/peers"
		}
	}`)

	_, err := config.Load(path)
	if err == nil || !strings.Contains(err.Error(), "bird_peers_dir") {
		t.Fatalf("want peers dir error, got %v", err)
	}
}

func TestLoadRejectsTLSWithoutKey(t *testing.T) {
	path := writeConfig(t, `{
		"agent_id": "sin1",
		"control_url": "https://control.example.net",
		"token": "t",
		"data_dir": "/tmp/agent",
		"apply": {"wireguard_dir": "/etc/wireguard", "bird_dir": "/etc/bird/dn42"},
		"tls": {"cert_file": "/etc/dn42/agent.pem"}
	}`)

	_, err := config.Load(path)
	if err == nil || !strings.Contains(err.Error(), "tls.cert_file") {
		t.Fatalf("want TLS pairing error, got %v", err)
	}
}

func TestLoadAcceptsMutualTLS(t *testing.T) {
	path := writeConfig(t, `{
		"agent_id": "sin1",
		"control_url": "https://127.0.0.1:8080",
		"token": "t",
		"data_dir": "/tmp/agent",
		"apply": {"wireguard_dir": "/etc/wireguard", "bird_dir": "/etc/bird/dn42"},
		"tls": {
			"ca_file": "/etc/dn42/ca.pem",
			"cert_file": "/etc/dn42/agent.pem",
			"key_file": "/etc/dn42/agent-key.pem",
			"server_name": "control"
		}
	}`)

	if _, err := config.Load(path); err != nil {
		t.Fatalf("Load: %v", err)
	}
}

func TestLoadRejectsPollWaitRange(t *testing.T) {
	path := writeConfig(t, `{
		"agent_id": "sin1",
		"control_url": "wss://control.example.net/api/agent",
		"token": "t",
		"data_dir": "/tmp/agent",
		"poll_wait_seconds": 999,
		"apply": {"wireguard_dir": "/etc/wireguard", "bird_dir": "/etc/bird/dn42"}
	}`)

	_, err := config.Load(path)
	if err == nil || !strings.Contains(err.Error(), "poll_wait_seconds") {
		t.Fatalf("want poll wait error, got %v", err)
	}
}
