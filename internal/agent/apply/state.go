package apply

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// State is the agent's local record of what it has applied. It doubles as the
// crash journal: Pending is written before any production file is touched.
type State struct {
	Revision  uint64            `json:"revision"`
	AppliedAt time.Time         `json:"applied_at,omitempty"`
	Files     map[string]string `json:"files,omitempty"`
	Pending   *Pending          `json:"pending,omitempty"`
}

// Pending journals an in-flight apply so a crash can be rolled back and
// reported as drift.
type Pending struct {
	Revision  uint64    `json:"revision"`
	StartedAt time.Time `json:"started_at"`
	Paths     []string  `json:"paths"`
}

func loadState(path string) (State, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return State{Files: map[string]string{}}, nil
	}
	if err != nil {
		return State{}, fmt.Errorf("apply: read state: %w", err)
	}

	var state State
	if err := json.Unmarshal(data, &state); err != nil {
		return State{}, fmt.Errorf("apply: parse state %s: %w", path, err)
	}
	if state.Files == nil {
		state.Files = map[string]string{}
	}
	return state, nil
}

func saveState(path string, state State) error {
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("apply: encode state: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("apply: create state dir: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".state-*.tmp")
	if err != nil {
		return fmt.Errorf("apply: create state temp file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("apply: write state: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("apply: chmod state: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("apply: sync state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("apply: close state: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("apply: replace state: %w", err)
	}
	return nil
}

func hashBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func hashFile(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()

	digest := sha256.New()
	if _, err := io.Copy(digest, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}
