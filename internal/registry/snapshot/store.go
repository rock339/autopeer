package snapshot

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"
)

const (
	defaultRef   = "refs/heads/master"
	defaultGit   = "git"
	maxBlobSize  = 4 << 20
	gitRepoCheck = "rev-parse"
)

// Options configures a registry git mirror.
type Options struct {
	// RepoDir is the local bare mirror path.
	RepoDir string
	// Remote is the registry URL or path. Required for the first clone.
	Remote string
	// Ref is the ref fetched and resolved; defaults to refs/heads/master.
	Ref string
	// GitBin overrides the git executable.
	GitBin string
	// Now overrides the clock (tests use a fixed value for golden output).
	Now func() time.Time
}

// Store owns a local git mirror of the dn42 registry.
type Store struct {
	opts Options
}

// New validates options and returns a store.
func New(opts Options) (*Store, error) {
	if strings.TrimSpace(opts.RepoDir) == "" {
		return nil, errors.New("snapshot: RepoDir is required")
	}
	if opts.Ref == "" {
		opts.Ref = defaultRef
	}
	if opts.GitBin == "" {
		opts.GitBin = defaultGit
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Store{opts: opts}, nil
}

// Fetch updates the local mirror and returns the resolved commit.
//
// The first call clones when the mirror is missing; later calls fetch the
// configured ref into the same name, so readers always see a complete commit.
func (s *Store) Fetch(ctx context.Context) (string, error) {
	if !s.hasRepo(ctx) {
		if s.opts.Remote == "" {
			return "", errors.New("snapshot: mirror missing and Remote is not configured")
		}
		if err := s.git(ctx, "clone", "--bare", "--quiet", "--", s.opts.Remote, s.opts.RepoDir); err != nil {
			return "", fmt.Errorf("snapshot: clone: %w", err)
		}
	} else if s.opts.Remote != "" {
		refspec := "+" + s.opts.Ref + ":" + s.opts.Ref
		if err := s.git(ctx, "-C", s.opts.RepoDir, "fetch", "--quiet", "--prune", s.opts.Remote, refspec); err != nil {
			return "", fmt.Errorf("snapshot: fetch: %w", err)
		}
	}
	return s.Head(ctx)
}

// Head resolves the configured ref to a commit.
func (s *Store) Head(ctx context.Context) (string, error) {
	commit, err := s.Resolve(ctx, s.opts.Ref)
	if err == nil {
		return commit, nil
	}
	return s.Resolve(ctx, "HEAD")
}

// Resolve turns any tree-ish (branch, tag, short hash) into a full commit hash.
func (s *Store) Resolve(ctx context.Context, rev string) (string, error) {
	rev = strings.TrimSpace(rev)
	if rev == "" {
		return "", errors.New("snapshot: empty revision")
	}
	if len(rev) > 128 || strings.HasPrefix(rev, "-") || strings.ContainsAny(rev, " \t\r\n") {
		return "", fmt.Errorf("snapshot: invalid revision %q", rev)
	}
	out, err := s.gitOutput(ctx, "-C", s.opts.RepoDir, "rev-parse", "--verify", rev+"^{commit}")
	if err != nil {
		return "", fmt.Errorf("snapshot: resolve %q: %w", rev, err)
	}
	return strings.TrimSpace(out), nil
}

// LoadAt parses the tree at rev into an immutable index.
func (s *Store) LoadAt(ctx context.Context, rev string) (*Index, error) {
	commit, err := s.Resolve(ctx, rev)
	if err != nil {
		return nil, err
	}

	cmd := exec.CommandContext(ctx, s.opts.GitBin, "-C", s.opts.RepoDir, "archive", "--format=tar", commit)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("snapshot: archive pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("snapshot: start git archive: %w", err)
	}

	blobs, readErr := readTar(stdout)
	waitErr := cmd.Wait()

	if readErr != nil {
		return nil, readErr
	}
	if waitErr != nil {
		return nil, fmt.Errorf("snapshot: git archive %s: %w: %s", commit, waitErr, strings.TrimSpace(stderr.String()))
	}
	return Build(commit, blobs, s.opts.Now())
}

func (s *Store) hasRepo(ctx context.Context) bool {
	_, err := s.gitOutput(ctx, "-C", s.opts.RepoDir, gitRepoCheck, "--git-dir")
	return err == nil
}

func (s *Store) git(ctx context.Context, args ...string) error {
	_, err := s.gitOutput(ctx, args...)
	return err
}

func (s *Store) gitOutput(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, s.opts.GitBin, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	out, err := cmd.Output()
	if err != nil {
		message := strings.TrimSpace(stderr.String())
		if message == "" {
			message = err.Error()
		}
		return "", fmt.Errorf("git %s: %s", strings.Join(args, " "), message)
	}
	return string(out), nil
}

func readTar(reader io.Reader) ([]Blob, error) {
	var blobs []Blob

	archive := tar.NewReader(reader)
	for {
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("snapshot: read archive: %w", err)
		}
		if header.Typeflag != tar.TypeReg || header.Size > maxBlobSize {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(archive, maxBlobSize+1))
		if err != nil {
			return nil, fmt.Errorf("snapshot: read %s: %w", header.Name, err)
		}
		if len(data) > maxBlobSize {
			continue
		}
		blobs = append(blobs, Blob{Path: header.Name, Data: data})
	}
	return blobs, nil
}
