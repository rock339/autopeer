package apply

import (
	"path/filepath"
	"slices"
	"strings"
)

// Layout describes where managed files live on this agent.
type Layout struct {
	WireGuardDir  string
	BirdConfigDir string
	BirdPeersDir  string
}

// RequestFor computes the smallest apply request that turns the applied hash
// set into the desired file set.
//
// force lists paths whose on-disk content drifted even though the control
// plane's hash is unchanged; those are rewritten without restarting anything
// that did not change. The boolean result is false when the node already
// matches the desired state.
func RequestFor(revision uint64, desired map[string][]byte, applied map[string]string, layout Layout, force []string) (Request, bool) {
	needsWrite := make(map[string]bool, len(desired))
	for path, content := range desired {
		if applied[path] != hashBytes(content) {
			needsWrite[path] = true
		}
	}
	for _, path := range force {
		if _, ok := desired[path]; ok {
			needsWrite[path] = true
		}
	}

	files := make([]File, 0, len(needsWrite))
	for path := range needsWrite {
		files = append(files, File{Path: path, Content: desired[path]})
	}
	slices.SortFunc(files, func(a, b File) int { return strings.Compare(a.Path, b.Path) })

	var removed []string
	for path := range applied {
		if _, keep := desired[path]; !keep {
			removed = append(removed, path)
		}
	}
	slices.Sort(removed)

	if len(files) == 0 && len(removed) == 0 {
		return Request{}, false
	}

	request := Request{Revision: revision, Files: files, Remove: removed}
	for _, path := range removed {
		if underDir(path, layout.WireGuardDir) {
			request.Stop = append(request.Stop, WireGuardInterface{
				Name:       interfaceName(path),
				ConfigPath: path,
			})
		}
	}
	for _, file := range files {
		if underDir(file.Path, layout.WireGuardDir) {
			request.WireGuard = append(request.WireGuard, WireGuardInterface{
				Name:       interfaceName(file.Path),
				ConfigPath: file.Path,
			})
		}
	}
	request.Reload = birdTouched(files, removed, layout)
	return request, true
}

func birdTouched(files []File, removed []string, layout Layout) bool {
	for _, file := range files {
		if underDir(file.Path, layout.BirdConfigDir) || underDir(file.Path, layout.BirdPeersDir) {
			return true
		}
	}
	for _, path := range removed {
		if underDir(path, layout.BirdConfigDir) || underDir(path, layout.BirdPeersDir) {
			return true
		}
	}
	return false
}

func underDir(path, root string) bool {
	if root == "" {
		return false
	}
	return isUnder(path, root)
}

func interfaceName(path string) string {
	return strings.TrimSuffix(filepath.Base(path), ".conf")
}
