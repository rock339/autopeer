// Package apply implements the agent-side apply pipeline: precheck, stage,
// commit, activate, verify and rollback.
package apply

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"dn42-autopeer/internal/render/wireguard"
)

// Phase names the stage an apply reached.
type Phase string

// Apply phases, in order. PhaseRollback is only reported through Result.Phase
// when rollback itself was attempted.
const (
	PhasePrecheck  Phase = "precheck"
	PhaseStage     Phase = "stage"
	PhaseCommit    Phase = "commit"
	PhaseActivate  Phase = "activate"
	PhaseVerify    Phase = "verify"
	PhaseRollback  Phase = "rollback"
	PhaseDone      Phase = "done"
	headerPrefix         = "# Managed by dn42-control;"
	maxFileSize          = 256 << 10
	maxOutputBytes       = 16 << 10
)

var ifacePattern = regexp.MustCompile(`^[A-Za-z0-9_]{1,15}$`)

// File is one managed file to write.
type File struct {
	Path    string
	Content []byte
}

// WireGuardInterface is one tunnel to restart and verify.
type WireGuardInterface struct {
	Name       string
	ConfigPath string
}

// Request is one apply operation, scoped to the peers that changed.
type Request struct {
	Revision uint64
	Files    []File
	Remove   []string
	// Stop lists interfaces to bring down before their config is removed. It is
	// the only point where wg-quick still has a config file to read.
	Stop      []WireGuardInterface
	WireGuard []WireGuardInterface
	Reload    bool
}

// Result reports the outcome of one apply.
type Result struct {
	Revision  uint64
	Phase     Phase
	OK        bool
	Unchanged bool
	Reverted  bool
	Output    string
	Files     []string
}

// Checker validates the whole request before anything is committed, for
// example by running `bird -p` over a staged tree.
type Checker func(ctx context.Context, files map[string][]byte) error

// Options configures an Applier.
type Options struct {
	// WireGuardDir and BirdDir are the only directories the agent may write.
	WireGuardDir string
	BirdDir      string
	// BackupDir keeps previous file contents per revision.
	BackupDir string
	// StatePath is the agent state/journal file.
	StatePath string

	WgQuick       string
	Wg            string
	Birdc         string
	ReloadCommand []string

	CommandTimeout time.Duration
	Checker        Checker
	Now            func() time.Time
}

// Applier owns the local apply pipeline. It is not safe for concurrent Apply
// calls; the agent serialises applies per node.
type Applier struct {
	opts     Options
	runner   Runner
	wgRoot   string
	birdRoot string
}

// New validates options and builds an Applier.
func New(opts Options, runner Runner) (*Applier, error) {
	if runner == nil {
		return nil, errors.New("apply: runner is required")
	}
	if opts.WireGuardDir == "" || opts.BirdDir == "" {
		return nil, errors.New("apply: WireGuardDir and BirdDir are required")
	}
	if opts.BackupDir == "" || opts.StatePath == "" {
		return nil, errors.New("apply: BackupDir and StatePath are required")
	}
	if len(opts.ReloadCommand) > 0 && opts.ReloadCommand[0] == "" {
		return nil, errors.New("apply: reload command is empty")
	}

	if opts.WgQuick == "" {
		opts.WgQuick = "wg-quick"
	}
	if opts.Wg == "" {
		opts.Wg = "wg"
	}
	if opts.Birdc == "" {
		opts.Birdc = "birdc"
	}
	if opts.CommandTimeout <= 0 {
		opts.CommandTimeout = 10 * time.Second
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}

	wgRoot, err := filepath.Abs(opts.WireGuardDir)
	if err != nil {
		return nil, fmt.Errorf("apply: resolve WireGuardDir: %w", err)
	}
	birdRoot, err := filepath.Abs(opts.BirdDir)
	if err != nil {
		return nil, fmt.Errorf("apply: resolve BirdDir: %w", err)
	}

	return &Applier{opts: opts, runner: runner, wgRoot: wgRoot, birdRoot: birdRoot}, nil
}

type session struct {
	applier *Applier
	ctx     context.Context
	req     Request
	state   State
	output  strings.Builder
}

// Apply runs the six-phase pipeline. A precheck failure never touches
// production files; a failure after commit is rolled back from the backups.
func (a *Applier) Apply(ctx context.Context, req Request) Result {
	result := Result{Revision: req.Revision, Phase: PhasePrecheck}
	for _, file := range req.Files {
		result.Files = append(result.Files, file.Path)
	}
	result.Files = append(result.Files, req.Remove...)
	slices.Sort(result.Files)

	if err := a.validateRequest(req); err != nil {
		result.Output = err.Error()
		return result
	}

	state, err := loadState(a.opts.StatePath)
	if err != nil {
		result.Output = err.Error()
		return result
	}
	if a.isUnchanged(req, state) {
		result.Phase = PhaseDone
		result.OK = true
		result.Unchanged = true
		result.Output = "unchanged"
		return result
	}

	current := &session{applier: a, ctx: ctx, req: req, state: state}

	if err := a.precheck(ctx, req); err != nil {
		result.Output = err.Error()
		return result
	}

	result.Phase = PhaseStage
	if err := current.stage(); err != nil {
		current.cleanupStaged()
		result.Output = current.trimmed(err)
		return result
	}

	result.Phase = PhaseCommit
	if err := current.commit(); err != nil {
		current.cleanupStaged()
		return current.fail(result, err)
	}

	result.Phase = PhaseActivate
	if err := current.activate(); err != nil {
		return current.fail(result, err)
	}

	result.Phase = PhaseVerify
	if err := current.verify(); err != nil {
		return current.fail(result, err)
	}

	if err := current.finish(); err != nil {
		result.Output = current.trimmed(err)
		return result
	}

	result.Phase = PhaseDone
	result.OK = true
	result.Output = current.trimmed(nil)
	return result
}

func (a *Applier) validateRequest(req Request) error {
	if req.Revision == 0 {
		return errors.New("apply: revision must be positive")
	}
	if len(req.Files) == 0 && len(req.Remove) == 0 {
		return errors.New("apply: nothing to do")
	}

	seen := make(map[string]bool, len(req.Files))
	for _, file := range req.Files {
		if seen[file.Path] {
			return fmt.Errorf("apply: %s is listed twice", file.Path)
		}
		seen[file.Path] = true
	}
	for _, path := range req.Remove {
		if seen[path] {
			return fmt.Errorf("apply: %s is both written and removed", path)
		}
	}

	for _, group := range [][]WireGuardInterface{req.Stop, req.WireGuard} {
		for _, iface := range group {
			if !ifacePattern.MatchString(iface.Name) {
				return fmt.Errorf("apply: interface %q is not a safe name", iface.Name)
			}
			abs, err := filepath.Abs(iface.ConfigPath)
			if err != nil {
				return fmt.Errorf("apply: resolve %s: %w", iface.ConfigPath, err)
			}
			if !isUnder(abs, a.wgRoot) {
				return fmt.Errorf("apply: interface config %s is outside %s", iface.ConfigPath, a.wgRoot)
			}
		}
	}
	return nil
}

// isUnchanged reports whether disk already matches the request at the same
// revision, so re-applying is a no-op instead of a tunnel restart.
func (a *Applier) isUnchanged(req Request, state State) bool {
	if state.Pending != nil || state.Revision != req.Revision {
		return false
	}
	for _, file := range req.Files {
		got, err := hashFile(file.Path)
		if err != nil || got != hashBytes(file.Content) {
			return false
		}
		if state.Files[file.Path] != got {
			return false
		}
	}
	for _, path := range req.Remove {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return true
}

func (a *Applier) precheck(ctx context.Context, req Request) error {
	seen := make(map[string]bool, len(req.Files))
	for _, file := range req.Files {
		if err := a.validateManagedPath(file.Path); err != nil {
			return err
		}
		if seen[file.Path] {
			return fmt.Errorf("apply: %s is listed twice", file.Path)
		}
		seen[file.Path] = true

		switch {
		case len(file.Content) == 0:
			return fmt.Errorf("apply: %s is empty", file.Path)
		case len(file.Content) > maxFileSize:
			return fmt.Errorf("apply: %s is larger than %d bytes", file.Path, maxFileSize)
		case bytes.IndexByte(file.Content, 0) >= 0:
			return fmt.Errorf("apply: %s contains a NUL byte", file.Path)
		case !bytes.HasPrefix(file.Content, []byte(headerPrefix)):
			return fmt.Errorf("apply: %s is not a managed file (missing header)", file.Path)
		}

		abs, err := filepath.Abs(file.Path)
		if err != nil {
			return fmt.Errorf("apply: resolve %s: %w", file.Path, err)
		}
		if isUnder(abs, a.wgRoot) {
			if !bytes.Contains(file.Content, []byte("[Interface]")) {
				return fmt.Errorf("apply: %s is not a WireGuard configuration", file.Path)
			}
			if bytes.Contains(file.Content, []byte(wireguard.PrivateKeyPlaceholder)) {
				return fmt.Errorf("apply: %s still contains the private key placeholder", file.Path)
			}
			continue
		}
		if !balancedBraces(file.Content) {
			return fmt.Errorf("apply: %s has unbalanced braces", file.Path)
		}
	}

	for _, path := range req.Remove {
		if err := a.validateManagedPath(path); err != nil {
			return err
		}
	}

	if a.opts.Checker != nil {
		files := make(map[string][]byte, len(req.Files))
		for _, file := range req.Files {
			files[file.Path] = file.Content
		}
		if err := a.opts.Checker(ctx, files); err != nil {
			return fmt.Errorf("apply: precheck: %w", err)
		}
	}
	return nil
}

func (a *Applier) validateManagedPath(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("apply: resolve %s: %w", path, err)
	}
	if abs == a.wgRoot || abs == a.birdRoot {
		return fmt.Errorf("apply: %s is a directory", path)
	}
	if !isUnder(abs, a.wgRoot) && !isUnder(abs, a.birdRoot) {
		return fmt.Errorf("apply: %s is outside the managed directories", path)
	}
	return nil
}

func (s *session) stage() error {
	for _, file := range s.req.Files {
		if err := writeFile(stagedPath(file.Path), file.Content, 0o640); err != nil {
			return fmt.Errorf("apply: stage %s: %w", file.Path, err)
		}
	}
	return nil
}

func (s *session) cleanupStaged() {
	for _, file := range s.req.Files {
		_ = os.Remove(stagedPath(file.Path))
	}
}

func (s *session) commit() error {
	paths := make([]string, 0, len(s.req.Files)+len(s.req.Remove))
	for _, file := range s.req.Files {
		paths = append(paths, file.Path)
	}
	paths = append(paths, s.req.Remove...)

	// Interfaces whose config is going away must be stopped first: after the
	// rename/delete below, wg-quick has no file left to read.
	for _, iface := range s.req.Stop {
		if _, err := s.run(s.applier.opts.WgQuick, "down", iface.ConfigPath); err != nil {
			s.logf("wg-quick down %s: %v (ignored)", iface.Name, err)
		}
	}

	// Back up first, then journal, then swap files in. If the agent dies during
	// backup nothing has changed on disk; once the journal exists every path
	// that previously existed has a backup, so rollback can safely restore it
	// and delete paths that were newly created.
	for _, path := range paths {
		if err := s.applier.backup(path, s.req.Revision); err != nil {
			return err
		}
	}

	s.state.Pending = &Pending{
		Revision:  s.req.Revision,
		StartedAt: s.applier.opts.Now().UTC(),
		Paths:     paths,
	}
	if err := saveState(s.applier.opts.StatePath, s.state); err != nil {
		return err
	}

	for _, file := range s.req.Files {
		if err := os.Rename(stagedPath(file.Path), file.Path); err != nil {
			return fmt.Errorf("apply: commit %s: %w", file.Path, err)
		}
	}
	for _, path := range s.req.Remove {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("apply: remove %s: %w", path, err)
		}
	}
	return nil
}

func (s *session) activate() error {
	for _, iface := range s.req.WireGuard {
		if _, err := s.run(s.applier.opts.WgQuick, "down", iface.ConfigPath); err != nil {
			// A missing interface is normal on first deploy.
			s.logf("wg-quick down %s: %v (ignored)", iface.Name, err)
		}
		if _, err := s.run(s.applier.opts.WgQuick, "up", iface.ConfigPath); err != nil {
			return fmt.Errorf("apply: wg-quick up %s: %w", iface.Name, err)
		}
	}
	if s.req.Reload && len(s.applier.opts.ReloadCommand) > 0 {
		command := s.applier.opts.ReloadCommand
		if _, err := s.run(command[0], command[1:]...); err != nil {
			return fmt.Errorf("apply: reload: %w", err)
		}
	}
	return nil
}

func (s *session) verify() error {
	for _, iface := range s.req.WireGuard {
		if _, err := s.run(s.applier.opts.Wg, "show", iface.Name); err != nil {
			return fmt.Errorf("apply: verify tunnel %s: %w", iface.Name, err)
		}
	}
	if s.req.Reload {
		for _, iface := range s.req.WireGuard {
			if _, err := s.run(s.applier.opts.Birdc, "show", "protocols", iface.Name); err != nil {
				return fmt.Errorf("apply: verify BIRD protocol %s: %w", iface.Name, err)
			}
		}
	}
	return nil
}

func (s *session) finish() error {
	for _, file := range s.req.Files {
		s.state.Files[file.Path] = hashBytes(file.Content)
	}
	for _, path := range s.req.Remove {
		delete(s.state.Files, path)
	}
	s.state.Revision = s.req.Revision
	s.state.AppliedAt = s.applier.opts.Now().UTC()
	s.state.Pending = nil
	return saveState(s.applier.opts.StatePath, s.state)
}

func (s *session) fail(result Result, cause error) Result {
	s.logf("error: %v", cause)

	if s.state.Pending == nil {
		// Nothing reached the production files, so there is nothing to undo.
		result.Output = s.trimmed(nil)
		return result
	}

	rollbackErr := s.rollback()
	if rollbackErr == nil {
		result.Reverted = true
	} else {
		result.Phase = PhaseRollback
		s.logf("rollback failed: %v", rollbackErr)
	}
	result.Output = s.trimmed(nil)
	return result
}

func (s *session) rollback() error {
	if s.state.Pending == nil {
		return nil
	}

	revision := s.state.Pending.Revision
	var problems []error

	for _, path := range s.state.Pending.Paths {
		backup := s.applier.backupPath(revision, path)
		_, statErr := os.Stat(backup)
		switch {
		case statErr == nil:
			if err := copyFile(backup, path); err != nil {
				problems = append(problems, err)
			}
		case errors.Is(statErr, os.ErrNotExist):
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				problems = append(problems, err)
			}
		default:
			problems = append(problems, statErr)
		}
	}

	// Bring the restored configuration back into effect, best effort: rollback
	// has already happened on disk, so failures here are reported but not
	// escalated. Stopped interfaces are restarted too, otherwise a failed
	// removal would leave them down.
	for _, group := range [][]WireGuardInterface{s.req.WireGuard, s.req.Stop} {
		for _, iface := range group {
			_, _ = s.run(s.applier.opts.WgQuick, "down", iface.ConfigPath)
			_, _ = s.run(s.applier.opts.WgQuick, "up", iface.ConfigPath)
		}
	}
	if s.req.Reload && len(s.applier.opts.ReloadCommand) > 0 {
		command := s.applier.opts.ReloadCommand
		_, _ = s.run(command[0], command[1:]...)
	}

	s.state.Pending = nil
	if err := saveState(s.applier.opts.StatePath, s.state); err != nil {
		problems = append(problems, err)
	}
	return errors.Join(problems...)
}

func (s *session) run(name string, args ...string) (string, error) {
	output, err := s.applier.runner.Run(s.ctx, name, args...)
	s.logf("$ %s %s", name, strings.Join(args, " "))
	if trimmed := strings.TrimSpace(output); trimmed != "" {
		s.logf("%s", trimmed)
	}
	if err != nil {
		s.logf("command failed: %v", err)
	}
	return output, err
}

func (s *session) logf(format string, args ...any) {
	fmt.Fprintf(&s.output, format+"\n", args...)
}

func (s *session) trimmed(err error) string {
	text := s.output.String()
	if len(text) > maxOutputBytes {
		text = text[:maxOutputBytes] + "\n[truncated]\n"
	}
	if err != nil {
		return strings.TrimSpace(text + "\n" + err.Error())
	}
	return strings.TrimSpace(text)
}

// Status reports drift between the recorded state and the files on disk.
type Status struct {
	Revision   uint64   `json:"revision"`
	Pending    bool     `json:"pending"`
	Dirty      bool     `json:"dirty"`
	Missing    []string `json:"missing,omitempty"`
	Mismatched []string `json:"mismatched,omitempty"`
}

// Applied returns the file hashes recorded for the last successful apply.
func (a *Applier) Applied() (map[string]string, error) {
	state, err := loadState(a.opts.StatePath)
	if err != nil {
		return nil, err
	}
	files := make(map[string]string, len(state.Files))
	for path, hash := range state.Files {
		files[path] = hash
	}
	return files, nil
}

// Observe compares tracked files with disk and reports whether the node
// matches what the agent last applied.
func (a *Applier) Observe() (Status, error) {
	state, err := loadState(a.opts.StatePath)
	if err != nil {
		return Status{}, err
	}

	status := Status{Revision: state.Revision, Pending: state.Pending != nil}
	for path, want := range state.Files {
		got, hashErr := hashFile(path)
		if errors.Is(hashErr, os.ErrNotExist) {
			status.Missing = append(status.Missing, path)
			continue
		}
		if hashErr != nil {
			return status, hashErr
		}
		if got != want {
			status.Mismatched = append(status.Mismatched, path)
		}
	}
	slices.Sort(status.Missing)
	slices.Sort(status.Mismatched)
	status.Dirty = status.Pending || len(status.Missing) > 0 || len(status.Mismatched) > 0
	return status, nil
}

// Recover rolls back a pending journal left by a crash. It does not re-apply
// the desired state; the reconciler does that after seeing the drift.
func (a *Applier) Recover() error {
	state, err := loadState(a.opts.StatePath)
	if err != nil {
		return err
	}
	if state.Pending == nil {
		return nil
	}

	revision := state.Pending.Revision
	var problems []error
	for _, path := range state.Pending.Paths {
		backup := a.backupPath(revision, path)
		if _, statErr := os.Stat(backup); statErr == nil {
			if err := copyFile(backup, path); err != nil {
				problems = append(problems, err)
			}
			continue
		} else if !errors.Is(statErr, os.ErrNotExist) {
			problems = append(problems, statErr)
			continue
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			problems = append(problems, err)
		}
	}

	state.Pending = nil
	if err := saveState(a.opts.StatePath, state); err != nil {
		problems = append(problems, err)
	}
	return errors.Join(problems...)
}

func (a *Applier) backup(path string, revision uint64) error {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("apply: stat %s: %w", path, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("apply: read %s: %w", path, err)
	}

	target := a.backupPath(revision, path)
	if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
		return fmt.Errorf("apply: create backup dir: %w", err)
	}
	if err := os.WriteFile(target, data, info.Mode().Perm()); err != nil {
		return fmt.Errorf("apply: write backup %s: %w", target, err)
	}
	return nil
}

func (a *Applier) backupPath(revision uint64, path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	sum := sha256.Sum256([]byte(abs))
	return filepath.Join(a.opts.BackupDir, fmt.Sprint(revision), hex.EncodeToString(sum[:])[:16])
}

func stagedPath(path string) string {
	return path + ".dn42new"
}

func isUnder(path, root string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	return rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func writeFile(path string, content []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := file.Write(content); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

func copyFile(source, target string) error {
	info, err := os.Stat(source)
	if err != nil {
		return fmt.Errorf("apply: stat %s: %w", source, err)
	}
	data, err := os.ReadFile(source)
	if err != nil {
		return fmt.Errorf("apply: read %s: %w", source, err)
	}
	if err := writeFile(target, data, info.Mode().Perm()); err != nil {
		return fmt.Errorf("apply: restore %s: %w", target, err)
	}
	return nil
}

// balancedBraces is a smoke test for truncated BIRD snippets. It does not
// understand strings or comments, which is acceptable because the files are
// generated, not hand-written.
func balancedBraces(content []byte) bool {
	depth := 0
	for _, b := range content {
		switch b {
		case '{':
			depth++
		case '}':
			depth--
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0
}
