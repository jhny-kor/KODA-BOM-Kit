//go:build linux

package localfs

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/sys/unix"
	"koda.local/security-sbom-linux/internal/model"
)

const sharedModelEntryLimit = 100_000
const sharedModelDepthLimit = 64

type sharedMount struct{ path, kind, device, root string }

const autoSharedModelMountLimit = 12

// AutoSharedModelDirs selects visible mounted shares without opening them or
// contacting their servers. Equivalent bind mounts are inspected once.
func AutoSharedModelDirs(hints []string) ([]string, int, error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	mounts, err := parseSharedMounts(bufio.NewScanner(f))
	if err != nil {
		return nil, 0, err
	}
	dirs, skipped := selectSharedModelDirs(mounts, hints)
	return dirs, skipped, nil
}

// IsSharedModelMount rechecks that dir is still the root of a visible share.
// It reads kernel mount metadata without opening the shared filesystem.
func IsSharedModelMount(dir string) (bool, error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return false, err
	}
	defer f.Close()
	mounts, err := parseSharedMounts(bufio.NewScanner(f))
	if err != nil {
		return false, err
	}
	return isSharedModelMount(dir, mounts), nil
}

func isSharedModelMount(dir string, mounts []sharedMount) bool {
	if !sharedPathAllowed(dir, mounts) {
		return false
	}
	kind := ""
	for _, m := range mounts {
		if m.path == dir {
			kind = m.kind
		}
	}
	return sharedFilesystem(kind)
}

func sharedPathAllowed(dir string, mounts []sharedMount) bool {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" {
		return false
	}
	for _, blocked := range []string{"/proc", "/sys", "/dev", "/run"} {
		if Within(blocked, dir) {
			return false
		}
	}
	for _, m := range mounts {
		if Within(m.path, dir) && (m.kind == "autofs" || m.kind == "proc" || m.kind == "sysfs" || m.kind == "devtmpfs" || m.kind == "devpts") {
			return false
		}
	}
	return true
}

func selectSharedModelDirs(mounts []sharedMount, hints []string) ([]string, int) {
	// A later record at the same mount point hides an earlier mount.
	visible := make(map[string]sharedMount)
	for _, m := range mounts {
		visible[m.path] = m
	}
	candidates := make([]sharedMount, 0, len(visible))
	for _, m := range visible {
		if sharedFilesystem(m.kind) && sharedPathAllowed(m.path, mounts) {
			candidates = append(candidates, m)
		}
	}
	rank := func(m sharedMount) int {
		for _, hint := range hints {
			if filepath.IsAbs(hint) && Within(m.path, filepath.Clean(hint)) {
				return 0
			}
		}
		for _, part := range strings.Split(strings.ToLower(m.path), "/") {
			if strings.Contains(part, "model") || part == "huggingface" || part == ".ollama" || part == "ollama" || part == ".lmstudio" {
				return 1
			}
		}
		return 2
	}
	sort.Slice(candidates, func(i, j int) bool {
		if a, b := rank(candidates[i]), rank(candidates[j]); a != b {
			return a < b
		}
		return candidates[i].path < candidates[j].path
	})
	seen := make(map[string]bool)
	var dirs []string
	skipped := 0
	for _, m := range candidates {
		key := m.kind + "\x00" + m.device + "\x00" + m.root
		// Synthetic or incomplete records cannot prove equivalence.
		if m.device == "" || m.root == "" {
			key = m.path
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		if len(dirs) == autoSharedModelMountLimit {
			skipped++
			continue
		}
		dirs = append(dirs, m.path)
	}
	return dirs, skipped
}

// BuildSharedModels admits only bounded model metadata from an explicitly
// selected mounted share. It never exposes files through the package plan.
func BuildSharedModels(ctx context.Context, dir string) (Plan, error) {
	return BuildSharedModelsWithHints(ctx, dir, nil)
}

// BuildSharedModelsWithHints inspects known model subdirectories before the
// remaining share, preserving evidence when an unrelated branch is unreadable.
func BuildSharedModelsWithHints(ctx context.Context, dir string, hints []string) (Plan, error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return Plan{}, err
	}
	defer f.Close()
	mounts, err := parseSharedMounts(bufio.NewScanner(f))
	if err != nil {
		return Plan{}, err
	}
	return buildSharedModelsWithHints(ctx, dir, mounts, hints)
}

func parseSharedMounts(sc *bufio.Scanner) ([]sharedMount, error) {
	sc.Buffer(make([]byte, 4096), 1<<20)
	var mounts []sharedMount
	for sc.Scan() {
		halves := strings.SplitN(sc.Text(), " - ", 2)
		if len(halves) != 2 {
			return nil, fmt.Errorf("invalid mount table")
		}
		left, right := strings.Fields(halves[0]), strings.Fields(halves[1])
		if len(left) < 5 || len(right) < 1 {
			return nil, fmt.Errorf("invalid mount fields")
		}
		decode := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
		path := decode.Replace(left[4])
		root := decode.Replace(left[3])
		if !filepath.IsAbs(path) || !filepath.IsAbs(root) {
			return nil, fmt.Errorf("invalid mount path")
		}
		mounts = append(mounts, sharedMount{path: filepath.Clean(path), kind: right[0], device: left[2], root: filepath.Clean(root)})
	}
	return mounts, sc.Err()
}

func sharedFilesystem(kind string) bool {
	switch kind {
	case "nfs", "nfs4", "cifs", "smb3", "ceph", "9p", "fuse.ceph", "fuse.glusterfs", "fuse.sshfs":
		return true
	}
	return false
}

func buildSharedModels(ctx context.Context, dir string, mounts []sharedMount) (Plan, error) {
	return buildSharedModelsWithHints(ctx, dir, mounts, nil)
}

func buildSharedModelsWithHints(ctx context.Context, dir string, mounts []sharedMount, hints []string) (Plan, error) {
	if err := ctx.Err(); err != nil {
		return Plan{}, err
	}
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" {
		return Plan{}, fmt.Errorf("shared model directory must be an absolute canonical path")
	}
	if !sharedPathAllowed(dir, mounts) {
		return Plan{}, fmt.Errorf("virtual shared model directory rejected")
	}
	owner := sharedMount{}
	for _, m := range mounts {
		if Within(m.path, dir) && len(m.path) >= len(owner.path) {
			owner = m
		}
	}
	if !sharedFilesystem(owner.kind) {
		return Plan{}, fmt.Errorf("shared model directory must be on a supported mounted network filesystem")
	}
	root, err := openCanonicalRoot(dir)
	if err != nil {
		return Plan{}, err
	}
	defer root.Close()
	probe, err := sharedDescriptor(root, ".", true)
	if err != nil {
		return Plan{}, err
	}
	probe.Close()
	info, err := root.Stat(".")
	if err != nil {
		return Plan{}, err
	}
	p := Plan{Root: dir, rootInfo: info, sharedModels: true, modelHeaders: map[string]string{}, links: map[string]string{}, deniedPaths: map[string]bool{}}
	for _, m := range mounts {
		if m.path != dir && Within(dir, m.path) {
			rel, _ := filepath.Rel(dir, m.path)
			p.Excluded = append(p.Excluded, "/"+LiteralPathPattern(rel))
		}
	}
	p.Excluded = append(p.Excluded, "/proc", "/sys", "/dev", "/run")
	p.patternCount = len(p.Excluded)
	count := 0
	issue := func(code string) {
		for _, existing := range p.Issues {
			if existing.Code == code {
				return
			}
		}
		p.Issues = append(p.Issues, model.Issue{Collector: "ai-models", Status: "incomplete", Code: code, Message: "shared model inspection was incomplete"})
	}
	exhausted := errors.New("shared model entry budget exhausted")
	completed := make(map[string]bool)
	excluded := func(name string) bool {
		if p.FiltersPath(name) {
			return true
		}
		for prefix := range completed {
			if name == prefix || strings.HasPrefix(name, prefix+"/") {
				return true
			}
		}
		if strings.Count(name, "/") >= sharedModelDepthLimit {
			issue("shared_model_depth_limit")
			return true
		}
		return false
	}
	visit := func(parent *os.Root, name string, info fs.FileInfo, err error) error {
		count++
		if count > sharedModelEntryLimit {
			issue("shared_model_entry_limit")
			return exhausted
		}
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				issue("shared_model_permission_denied")
			} else {
				issue("shared_model_entry_unavailable")
			}
			return nil
		}
		if info.Mode()&os.ModeSymlink != 0 {
			target, e := parent.Readlink(info.Name())
			if e != nil {
				issue("shared_model_link_unavailable")
				return nil
			}
			p.links[name] = filepath.ToSlash(target)
			return nil
		}
		if info.Mode().IsRegular() {
			if info.Mode().Perm()&0444 == 0 {
				issue("shared_model_permission_denied")
			} else {
				p.modelHeaders[name] = name
				p.ModelHeaderPaths = append(p.ModelHeaderPaths, name)
			}
		}
		return nil
	}
	// Hints are already observed launch paths. Opening them remains confined to
	// this mount, never follows links, and cannot activate nested mounts.
	for _, hint := range hints {
		if len(completed) >= 32 {
			break
		}
		if !filepath.IsAbs(hint) || !Within(dir, hint) {
			continue
		}
		relative, e := filepath.Rel(dir, filepath.Clean(hint))
		relative = filepath.ToSlash(relative)
		if e != nil || relative == "." || excluded(relative) {
			continue
		}
		child, e := openSharedDirectory(root, relative)
		if e != nil {
			continue
		} // A hint can name a file or an unavailable path.
		e = walkDirectoryWithOpener(ctx, root, child, relative, excluded, visit, openSharedDirectory)
		completed[relative] = true
		if e != nil {
			err = e
			break
		}
	}
	if err == nil {
		err = walkDirectoryWithOpener(ctx, root, root, ".", excluded, visit, openSharedDirectory)
	}
	if err != nil && !errors.Is(err, exhausted) {
		return Plan{}, err
	}
	for name := range p.links {
		canonical, _, e := p.ResolveIndexedPath(name)
		if e == nil && p.modelHeaders[canonical] != "" {
			p.modelHeaders[name] = canonical
			p.ModelHeaderPaths = append(p.ModelHeaderPaths, name)
		}
	}
	// Every entry is unavailable to general-purpose collectors, even small files.
	for name := range p.modelHeaders {
		p.deniedPaths[name] = true
	}
	for name := range p.links {
		p.deniedPaths[name] = true
	}
	sort.Strings(p.ModelHeaderPaths)
	return p, nil
}

func sharedDescriptor(root *os.Root, name string, directory bool) (*os.File, error) {
	anchor, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer anchor.Close()
	flags := unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC
	if directory {
		flags |= unix.O_DIRECTORY
	}
	fd, err := unix.Openat2(int(anchor.Fd()), name, &unix.OpenHow{Flags: uint64(flags), Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV})
	if err != nil {
		return nil, fmt.Errorf("shared model mount confinement: %w", err)
	}
	return os.NewFile(uintptr(fd), name), nil
}

func openSharedDirectory(root *os.Root, name string) (*os.Root, error) {
	f, err := sharedDescriptor(root, name, true)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return os.OpenRoot(descriptorPath(f))
}

func openSharedModelHeader(root *os.Root, name string) (*os.File, os.FileInfo, error) {
	pinned, err := sharedDescriptor(root, name, false)
	if err != nil {
		return nil, nil, err
	}
	defer pinned.Close()
	before, err := pinned.Stat()
	if err != nil || !before.Mode().IsRegular() {
		return nil, nil, errEvidenceChanged
	}
	fd, err := unix.Open(descriptorPath(pinned), unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) {
		f.Close()
		return nil, nil, errEvidenceChanged
	}
	return f, after, nil
}
