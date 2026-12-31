//go:build !linux && !darwin && !windows

package localfs

func RemoteMounts() ([]string, error) { return nil, nil }
