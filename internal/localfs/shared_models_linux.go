//go:build linux

package localfs

import (
	"bufio"
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/sys/unix"
)

const sharedModelEntryLimit = 100_000
const sharedModelDepthLimit = 64

type sharedMount struct{ path, kind string }

// BuildSharedModels admits only bounded model metadata from an explicitly
// selected mounted share. It never exposes files through the package plan.
func BuildSharedModels(ctx context.Context, dir string) (Plan, error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return Plan{}, err
	}
	defer f.Close()
	mounts, err := parseSharedMounts(bufio.NewScanner(f))
	if err != nil {
		return Plan{}, err
	}
	return buildSharedModels(ctx, dir, mounts)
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
		path := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(left[4])
		if !filepath.IsAbs(path) {
			return nil, fmt.Errorf("invalid mount path")
		}
		mounts = append(mounts, sharedMount{filepath.Clean(path), right[0]})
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
	if err := ctx.Err(); err != nil {
		return Plan{}, err
	}
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" {
		return Plan{}, fmt.Errorf("shared model directory must be an absolute canonical path")
	}
	for _, blocked := range []string{"/proc", "/sys", "/dev", "/run"} {
		if Within(blocked, dir) {
			return Plan{}, fmt.Errorf("virtual shared model directory rejected")
		}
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
	// Do not enter autofs or another virtual mount while reaching the selected share.
	for _, m := range mounts {
		if Within(m.path, dir) && m.path != owner.path && (m.kind == "autofs" || m.kind == "proc" || m.kind == "sysfs" || m.kind == "devtmpfs" || m.kind == "devpts") {
			return Plan{}, fmt.Errorf("virtual mount ancestor rejected")
		}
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
	err = walkDirectoryWithOpener(ctx, root, root, ".", p.FiltersPath, func(parent *os.Root, name string, info fs.FileInfo, err error) error {
		count++
		if count > sharedModelEntryLimit {
			return fmt.Errorf("shared model entry limit exceeded (%d)", sharedModelEntryLimit)
		}
		if strings.Count(name, "/") >= sharedModelDepthLimit {
			return fmt.Errorf("shared model directory depth limit exceeded (%d)", sharedModelDepthLimit)
		}
		if err != nil {
			return fmt.Errorf("shared model entry %q: %w", name, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			target, e := parent.Readlink(info.Name())
			if e != nil {
				return e
			}
			p.links[name] = filepath.ToSlash(target)
			return nil
		}
		if info.Mode().IsRegular() && info.Mode().Perm()&0444 != 0 {
			p.modelHeaders[name] = name
			p.ModelHeaderPaths = append(p.ModelHeaderPaths, name)
		}
		return nil
	}, openSharedDirectory)
	if err != nil {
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
