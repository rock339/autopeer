// Package config loads the agent's runtime configuration from a JSON file.
//
// The file is expected to be root-owned and mode 0600: it carries the agent
// token and the locations the agent is allowed to write.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// Defaults applied after decoding.
const (
	DefaultPollWaitSeconds       = 25
	DefaultCommandTimeoutSeconds = 10
)

// ApplyConfig is where and how the agent writes router configuration.
type ApplyConfig struct {
	WireGuardDir  string `json:"wireguard_dir"`
	BirdDir       string `json:"bird_dir"`
	BirdConfigDir string `json:"bird_config_dir"`
	BirdPeersDir  string `json:"bird_peers_dir"`
	StatePath     string `json:"state_path"`
	BackupDir     string `json:"backup_dir"`
	// WireGuardPrivateKeyFile is the node's WireGuard private key (one line,
	// `wg genkey` output). Defaults to $data_dir/wireguard.key.
	WireGuardPrivateKeyFile string   `json:"wireguard_private_key_file"`
	WgQuickPath             string   `json:"wg_quick_path"`
	WgPath                  string   `json:"wg_path"`
	BirdcPath               string   `json:"birdc_path"`
	ReloadCommand           []string `json:"reload_command"`
}

// Config is the agent's local runtime configuration.
type Config struct {
	// AgentID matches the node record in the control plane.
	AgentID string `json:"agent_id"`
	// ControlURL is the control plane endpoint the agent dials out to.
	ControlURL string `json:"control_url"`
	// Token authenticates the agent to the control plane.
	Token string `json:"token"`
	// DataDir holds backups, staged files and the agent state file.
	DataDir string `json:"data_dir"`
	// PollWaitSeconds is the long-poll budget for work requests.
	PollWaitSeconds int `json:"poll_wait_seconds"`
	// CommandTimeoutSeconds bounds each external command.
	CommandTimeoutSeconds int `json:"command_timeout_seconds"`
	// Apply describes the router-side paths and commands.
	Apply ApplyConfig `json:"apply"`
	// AllowPlaintextControl permits http/ws control URLs. It exists only for
	// the local demo and must stay false on real routers.
	AllowPlaintextControl bool `json:"allow_plaintext_control"`
	// TLS configures server verification and an optional client certificate.
	TLS TLSConfig `json:"tls"`
}

// TLSConfig points at the files used for control-plane TLS or mTLS.
type TLSConfig struct {
	CAFile     string `json:"ca_file"`
	CertFile   string `json:"cert_file"`
	KeyFile    string `json:"key_file"`
	ServerName string `json:"server_name"`
}

// Load reads, decodes, applies defaults and validates the configuration.
func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config %s: %w", path, err)
	}

	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()

	var cfg Config
	if err := decoder.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("parse config %s: %w", path, err)
	}

	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return Config{}, fmt.Errorf("validate config %s: %w", path, err)
	}
	return cfg, nil
}

func (c *Config) applyDefaults() {
	c.AgentID = strings.TrimSpace(c.AgentID)
	c.ControlURL = strings.TrimSpace(c.ControlURL)
	c.Token = strings.TrimSpace(c.Token)
	c.DataDir = strings.TrimSpace(c.DataDir)

	if c.PollWaitSeconds <= 0 {
		c.PollWaitSeconds = DefaultPollWaitSeconds
	}
	if c.CommandTimeoutSeconds <= 0 {
		c.CommandTimeoutSeconds = DefaultCommandTimeoutSeconds
	}

	c.Apply.WireGuardDir = strings.TrimSpace(c.Apply.WireGuardDir)
	c.Apply.BirdDir = strings.TrimSpace(c.Apply.BirdDir)
	c.Apply.BirdConfigDir = strings.TrimSpace(c.Apply.BirdConfigDir)
	c.Apply.BirdPeersDir = strings.TrimSpace(c.Apply.BirdPeersDir)
	c.Apply.StatePath = strings.TrimSpace(c.Apply.StatePath)
	c.Apply.BackupDir = strings.TrimSpace(c.Apply.BackupDir)
	c.Apply.WireGuardPrivateKeyFile = strings.TrimSpace(c.Apply.WireGuardPrivateKeyFile)
	c.Apply.WgQuickPath = strings.TrimSpace(c.Apply.WgQuickPath)
	c.Apply.WgPath = strings.TrimSpace(c.Apply.WgPath)
	c.Apply.BirdcPath = strings.TrimSpace(c.Apply.BirdcPath)

	if c.Apply.WgQuickPath == "" {
		c.Apply.WgQuickPath = "wg-quick"
	}
	if c.Apply.WgPath == "" {
		c.Apply.WgPath = "wg"
	}
	if c.Apply.BirdcPath == "" {
		c.Apply.BirdcPath = "birdc"
	}
	if c.Apply.BirdConfigDir == "" {
		c.Apply.BirdConfigDir = c.Apply.BirdDir
	}
	if c.Apply.BirdPeersDir == "" && c.Apply.BirdDir != "" {
		c.Apply.BirdPeersDir = filepath.Join(c.Apply.BirdDir, "peers")
	}
	if c.Apply.StatePath == "" && c.DataDir != "" {
		c.Apply.StatePath = filepath.Join(c.DataDir, "state.json")
	}
	if c.Apply.BackupDir == "" && c.DataDir != "" {
		c.Apply.BackupDir = filepath.Join(c.DataDir, "backup")
	}
	if c.Apply.WireGuardPrivateKeyFile == "" && c.DataDir != "" {
		c.Apply.WireGuardPrivateKeyFile = filepath.Join(c.DataDir, "wireguard.key")
	}
	if len(c.Apply.ReloadCommand) == 0 {
		c.Apply.ReloadCommand = []string{c.Apply.BirdcPath, "configure"}
	}

	c.TLS.CAFile = strings.TrimSpace(c.TLS.CAFile)
	c.TLS.CertFile = strings.TrimSpace(c.TLS.CertFile)
	c.TLS.KeyFile = strings.TrimSpace(c.TLS.KeyFile)
	c.TLS.ServerName = strings.TrimSpace(c.TLS.ServerName)
}

// Validate reports whether the configuration is usable.
func (c Config) Validate() error {
	var problems []error
	if c.AgentID == "" {
		problems = append(problems, errors.New("agent_id is required"))
	}
	if c.ControlURL == "" {
		problems = append(problems, errors.New("control_url is required"))
	}
	if c.Token == "" {
		problems = append(problems, errors.New("token is required"))
	}
	if c.DataDir == "" {
		problems = append(problems, errors.New("data_dir is required"))
	}
	if c.ControlURL != "" {
		if err := validateURL(c.ControlURL, c.AllowPlaintextControl); err != nil {
			problems = append(problems, err)
		}
	}
	if c.PollWaitSeconds < 1 || c.PollWaitSeconds > 120 {
		problems = append(problems, fmt.Errorf("poll_wait_seconds must be between 1 and 120, got %d", c.PollWaitSeconds))
	}
	if c.CommandTimeoutSeconds < 1 || c.CommandTimeoutSeconds > 120 {
		problems = append(problems, fmt.Errorf("command_timeout_seconds must be between 1 and 120, got %d", c.CommandTimeoutSeconds))
	}

	for name, path := range map[string]string{
		"wireguard_dir":              c.Apply.WireGuardDir,
		"bird_dir":                   c.Apply.BirdDir,
		"bird_config_dir":            c.Apply.BirdConfigDir,
		"bird_peers_dir":             c.Apply.BirdPeersDir,
		"state_path":                 c.Apply.StatePath,
		"backup_dir":                 c.Apply.BackupDir,
		"wireguard_private_key_file": c.Apply.WireGuardPrivateKeyFile,
	} {
		if path == "" {
			problems = append(problems, fmt.Errorf("apply.%s is required", name))
			continue
		}
		if !filepath.IsAbs(path) {
			problems = append(problems, fmt.Errorf("apply.%s must be an absolute path, got %q", name, path))
		}
	}

	if c.Apply.BirdConfigDir != "" && c.Apply.BirdDir != "" && !under(c.Apply.BirdConfigDir, c.Apply.BirdDir) {
		problems = append(problems, errors.New("apply.bird_config_dir must live inside apply.bird_dir"))
	}
	if c.Apply.BirdPeersDir != "" && c.Apply.BirdDir != "" && !under(c.Apply.BirdPeersDir, c.Apply.BirdDir) {
		problems = append(problems, errors.New("apply.bird_peers_dir must live inside apply.bird_dir"))
	}
	for _, part := range c.Apply.ReloadCommand {
		if strings.TrimSpace(part) == "" {
			problems = append(problems, errors.New("apply.reload_command must not contain empty arguments"))
			break
		}
	}
	if (c.TLS.CertFile == "") != (c.TLS.KeyFile == "") {
		problems = append(problems, errors.New("tls.cert_file and tls.key_file must be set together"))
	}
	return errors.Join(problems...)
}

func under(path, root string) bool {
	relative, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	return relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

func validateURL(raw string, allowPlaintext bool) error {
	parsed, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("control_url is not a valid URL: %w", err)
	}
	switch parsed.Scheme {
	case "https", "wss":
		return nil
	case "http", "ws":
		if allowPlaintext {
			return nil
		}
		return errors.New("control_url must use TLS (https or wss)")
	default:
		return fmt.Errorf("control_url scheme %q is not supported", parsed.Scheme)
	}
}
