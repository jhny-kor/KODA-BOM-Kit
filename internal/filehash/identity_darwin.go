//go:build darwin

package filehash

import (
	"fmt"
	"os"
	"syscall"
)

func identityOf(st os.FileInfo) (Identity, bool) {
	raw, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() {
		return Identity{}, false
	}
	return Identity{Device: uint64(raw.Dev), Inode: raw.Ino, Size: st.Size(),
		MTime: [2]int64{st.ModTime().Unix(), int64(st.ModTime().Nanosecond())},
		CTime: [2]int64{raw.Ctimespec.Sec, raw.Ctimespec.Nsec}}, true
}

func bootScope() (string, error) {
	return "", fmt.Errorf("persistent hash cache requires Linux")
}

func cacheableFS(*os.File) bool { return false }
