//go:build linux

package filehash

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func identityOf(st os.FileInfo) (Identity, bool) {
	raw, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() {
		return Identity{}, false
	}
	return Identity{Device: uint64(raw.Dev), Inode: raw.Ino, Size: st.Size(),
		MTime: [2]int64{st.ModTime().Unix(), int64(st.ModTime().Nanosecond())},
		CTime: [2]int64{raw.Ctim.Sec, raw.Ctim.Nsec}}, true
}

func bootScope() (string, error) {
	bootRaw, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	boot := strings.TrimSpace(string(bootRaw))
	decoded, decodeErr := hex.DecodeString(strings.ReplaceAll(boot, "-", ""))
	if err != nil || decodeErr != nil || len(boot) != 36 || len(decoded) != 16 {
		return "", fmt.Errorf("Linux boot identity unavailable for authenticated cache")
	}
	sum := sha256.Sum256(decoded)
	return hex.EncodeToString(sum[:]), nil
}

func cacheableFS(f *os.File) bool {
	var stats unix.Statfs_t
	if err := unix.Fstatfs(int(f.Fd()), &stats); err != nil {
		return false
	}
	switch uint64(stats.Type) {
	case unix.EXT4_SUPER_MAGIC, unix.XFS_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC, unix.TMPFS_MAGIC:
		return true
	}
	return false
}
