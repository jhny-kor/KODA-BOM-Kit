package localfs

import "golang.org/x/sys/windows"

// UNC paths are already rejected by splitLocalPath. A mapped drive also
// has an ordinary drive letter, so check its type before opening a path.
func RemoteMounts() ([]string, error) {
	drives, err := windows.GetLogicalDrives()
	if err != nil {
		return nil, err
	}
	var excluded []string
	for i := 0; i < 26; i++ {
		if drives&(1<<i) == 0 {
			continue
		}
		drive := string(rune('A'+i)) + ":\\"
		ptr, err := windows.UTF16PtrFromString(drive)
		if err != nil {
			return nil, err
		}
		if windows.GetDriveType(ptr) == windows.DRIVE_REMOTE {
			excluded = append(excluded, drive)
		}
	}
	return excluded, nil
}
