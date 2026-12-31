package localfs

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestResolveLocalOutputPath(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(root)
	for _, input := range []string{"./bom-output", filepath.Join(root, "bom-output")} {
		want := filepath.Join(root, "bom-output")
		got, err := ResolveLocal(input)
		if err != nil || got != want {
			t.Fatalf("ResolveLocal(%q) = %q, %v, want %q", input, got, err, want)
		}
	}
}

func TestResolveLocalRestartsAtAbsoluteLinkVolume(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "target")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("cannot create a Windows symbolic link: %v", err)
		}
		t.Fatal(err)
	}
	input := filepath.Join(link, "bom-output")
	want := filepath.Join(target, "bom-output")
	if got, err := ResolveLocal(input); err != nil || got != want {
		t.Fatalf("ResolveLocal(%q) = %q, %v, want %q", input, got, err, want)
	}
}

func TestResolveLocalRejectsRemoteOrVirtualPaths(t *testing.T) {
	var input string
	var message string
	switch runtime.GOOS {
	case "linux":
		input = "/proc/self"
		message = "remote or virtual filesystem path rejected"
	case "windows":
		input = `\\server\share\bom-output`
		message = "network or device filesystem path rejected"
	default:
		t.Skip("platform has no remote mount checks")
	}
	if _, err := ResolveLocal(input); err == nil || !strings.Contains(err.Error(), message) {
		t.Fatalf("ResolveLocal(%q) error = %v, want %q", input, err, message)
	}
}
