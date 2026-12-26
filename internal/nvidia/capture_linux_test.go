//go:build linux

package nvidia

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCaptureBracketsDriverPIDWithProcIdentity(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	stat := func(pid, ticks int) string {
		return fmt.Sprintf("%d (model worker)%s %d 0", pid, strings.Repeat(" 1", 19), ticks)
	}
	write("etc/machine-id", strings.Repeat("c", 32))
	write("proc/sys/kernel/random/boot_id", "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
	write("proc/42/stat", stat(42, 100))
	write("proc/43/stat", stat(43, 101))
	write("proc/self/status", fmt.Sprintf("NSpid:\t%d\n", os.Getpid()))
	if err := os.MkdirAll(filepath.Join(dir, "proc/self/ns"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("pid:[12345]", filepath.Join(dir, "proc/self/ns/pid")); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	start, err := Begin(context.Background(), root)
	if err != nil || start.Processes[42] != 100 || start.Processes[43] != 101 {
		t.Fatalf("begin: %+v, %v", start, err)
	}
	raw, err := json.Marshal(start)
	if err != nil {
		t.Fatal(err)
	}
	write("start.json", string(raw))
	write("proc/43/stat", stat(43, 120)) // PID was reused during the XML observation.
	result, err := Capture(context.Background(), root, filepath.Join(dir, "start.json"), "", strings.NewReader(h100XML))
	if err != nil {
		t.Fatal(err)
	}
	got := result.GPUs[0].Processes
	if got[0].StartTicks != 100 || got[1].StartTicks != 0 {
		t.Fatalf("query start/end witness mismatch: %+v", got)
	}
}
