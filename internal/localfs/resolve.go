package localfs

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ResolveLocal checks every path component against remote/virtual mounts BEFORE
// lstat/readlink. This also protects explicitly supplied archives and output paths.
// A missing trailing path is allowed for creation; callers validate input type.
func ResolveLocal(input string) (string, error) {
	abs, e := filepath.Abs(input)
	if e != nil {
		return "", e
	}
	mounts, e := RemoteMounts()
	if e != nil {
		return "", fmt.Errorf("cannot verify local filesystem mounts")
	}
	resolved, parts, e := splitLocalPath(abs)
	if e != nil {
		return "", e
	}
	links := 0
	for len(parts) > 0 {
		part := parts[0]
		parts = parts[1:]
		if part == "" || part == "." {
			continue
		}
		candidate := filepath.Join(resolved, part)
		for _, m := range mounts {
			if Within(m, candidate) {
				return "", fmt.Errorf("remote or virtual filesystem path rejected")
			}
		}
		info, err := os.Lstat(candidate)
		if os.IsNotExist(err) {
			tail := filepath.Join(append([]string{candidate}, parts...)...)
			for _, m := range mounts {
				if Within(m, tail) {
					return "", fmt.Errorf("remote filesystem path rejected")
				}
			}
			return tail, nil
		}
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			links++
			if links > 40 {
				return "", fmt.Errorf("symbolic link depth exceeded")
			}
			target, err := os.Readlink(candidate)
			if err != nil {
				return "", err
			}
			switch {
			case filepath.IsAbs(target):
			case len(target) > 0 && os.IsPathSeparator(target[0]):
				// A Windows drive-root-relative target uses the link's volume.
				target = filepath.VolumeName(resolved) + target
			case filepath.VolumeName(target) != "":
				return "", fmt.Errorf("drive-relative symbolic link target rejected")
			default:
				target = filepath.Join(resolved, target)
			}
			var targetParts []string
			resolved, targetParts, err = splitLocalPath(target)
			if err != nil {
				return "", err
			}
			parts = append(targetParts, parts...)
			continue
		}
		resolved = candidate
	}
	return resolved, nil
}

func splitLocalPath(path string) (string, []string, error) {
	path = filepath.Clean(path)
	volume := filepath.VolumeName(path)
	separator := string(filepath.Separator)
	if strings.HasPrefix(volume, separator+separator) {
		return "", nil, fmt.Errorf("network or device filesystem path rejected")
	}
	anchor := volume + separator
	return anchor, strings.Split(strings.TrimPrefix(path, anchor), separator), nil
}

// OpenCanonicalDirectory opens the already resolved local path without
// following a replacement symlink.
func OpenCanonicalDirectory(canonical string) (*os.Root, error) {
	return openCanonicalRoot(canonical)
}

// OpenOutputDirectory creates a resolved local directory if necessary. Each
// component is opened beneath its pinned parent before proceeding.
func OpenOutputDirectory(canonical string) (*os.Root, error) {
	if !filepath.IsAbs(canonical) {
		return nil, fmt.Errorf("output directory must be absolute")
	}
	volume := filepath.VolumeName(canonical)
	anchor := volume + string(filepath.Separator)
	root, err := os.OpenRoot(anchor)
	if err != nil {
		return nil, err
	}
	for part := range strings.SplitSeq(strings.TrimPrefix(canonical, anchor), string(filepath.Separator)) {
		if part == "" {
			continue
		}
		if part == "." || part == ".." {
			root.Close()
			return nil, fmt.Errorf("output directory must be canonical")
		}
		if _, err := root.Lstat(part); os.IsNotExist(err) {
			if e := root.Mkdir(part, 0700); e != nil && !os.IsExist(e) {
				root.Close()
				return nil, e
			}
		}
		dir, err := openRelativeDirectory(root, part)
		root.Close()
		if err != nil {
			return nil, err
		}
		root = dir
	}
	return root, nil
}
