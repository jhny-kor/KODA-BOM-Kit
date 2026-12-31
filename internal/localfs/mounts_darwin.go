package localfs

import (
	"errors"
	"golang.org/x/sys/unix"
)

// Read only the cached mount table. Asking for fresh statistics can itself
// wake a disconnected server or trigger an automount.
func RemoteMounts() ([]string, error) {
	count, err := unix.Getfsstat(nil, unix.MNT_NOWAIT)
	if err != nil {
		return nil, err
	}
	mounts := make([]unix.Statfs_t, count+16)
	n, err := unix.Getfsstat(mounts, unix.MNT_NOWAIT)
	if err != nil {
		return nil, err
	}
	if n >= len(mounts) {
		return nil, errors.New("mount table changed during inspection")
	}
	var excluded []string
	for i := range mounts[:n] {
		m := &mounts[i]
		if m.Flags&unix.MNT_LOCAL == 0 || unix.ByteSliceToString(m.Fstypename[:]) == "autofs" {
			excluded = append(excluded, unix.ByteSliceToString(m.Mntonname[:]))
		}
	}
	return excluded, nil
}
