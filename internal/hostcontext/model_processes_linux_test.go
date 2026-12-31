//go:build linux

package hostcontext

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMinimalModelProcesses(t *testing.T) {
	dir := t.TempDir()
	for _, p := range []string{"proc/42/ns", "proc/self/ns"} {
		if err := os.MkdirAll(filepath.Join(dir, p), 0700); err != nil {
			t.Fatal(err)
		}
	}
	fields := make([]string, 20)
	for i := range fields {
		fields[i] = "0"
	}
	fields[0] = "S"
	fields[19] = "1234"
	for p, data := range map[string]string{"proc/42/stat": "42 (vllm) " + strings.Join(fields, " "), "proc/42/cmdline": "vllm\x00serve\x00Org/M\x00--api-key\x00SECRET\x00"} {
		if err := os.WriteFile(filepath.Join(dir, p), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for p, target := range map[string]string{"proc/42/exe": "/usr/bin/vllm", "proc/42/ns/mnt": "mnt:[2]", "proc/self/ns/mnt": "mnt:[1]"} {
		if err := os.Symlink(target, filepath.Join(dir, p)); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	got, issues := modelProcesses(context.Background(), root, nil)
	if len(issues) != 0 || len(got) != 1 || got[0].StartTicks != 1234 || len(got[0].ModelReferences) != 1 || got[0].ModelReferences[0] != "Org/M" || got[0].FilesystemComparable {
		t.Fatalf("%+v %+v", got, issues)
	}
	blocked, _ := modelProcesses(context.Background(), root, []string{"usr/bin"})
	if len(blocked) != 0 {
		t.Fatal("excluded executable observed")
	}
}
