//go:build linux

package localfs

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSharedModelPlanBounds(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"config.json", "weights.gguf", "nested/secret.gguf"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for name, target := range map[string]string{"alias.gguf": "weights.gguf", "escape.gguf": "/proc/self/mem", "nested-alias.gguf": "nested/secret.gguf"} {
		if err := os.Symlink(target, filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}
	mounts := []sharedMount{{path: root, kind: "nfs4"}, {path: filepath.Join(root, "nested"), kind: "tmpfs"}}
	p, err := buildSharedModels(context.Background(), root, mounts)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Paths) != 0 {
		t.Fatal("shared files exposed for package parsing")
	}
	r, err := p.OpenRoot()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, name := range []string{"config.json", "weights.gguf", "alias.gguf"} {
		f, _, err := p.OpenModelHeader(r, name)
		if err != nil {
			t.Fatal(name, err)
		}
		f.Close()
		if f, _, err = p.OpenIndexedRegular(r, name); err == nil {
			f.Close()
			t.Fatal("full read allowed", name)
		}
	}
	for _, name := range []string{"escape.gguf", "nested/secret.gguf", "nested-alias.gguf"} {
		if f, _, err := p.OpenModelHeader(r, name); err == nil {
			f.Close()
			t.Fatal("unsafe header allowed", name)
		}
	}
}

func TestSharedModelRootValidation(t *testing.T) {
	root := t.TempDir()
	for _, kind := range []string{"proc", "sysfs", "autofs", "tmpfs", "fuse"} {
		if _, err := buildSharedModels(context.Background(), root, []sharedMount{{path: root, kind: kind}}); err == nil {
			t.Fatal("accepted", kind)
		}
	}
	if _, err := buildSharedModels(context.Background(), "/proc", []sharedMount{{path: "/", kind: "nfs4"}}); err == nil {
		t.Fatal("accepted proc")
	}
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(root, alias); err != nil {
		t.Fatal(err)
	}
	if _, err := buildSharedModels(context.Background(), alias, []sharedMount{{path: alias, kind: "nfs4"}}); err == nil {
		t.Fatal("accepted root symlink")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := buildSharedModels(ctx, root, []sharedMount{{path: root, kind: "nfs4"}}); err == nil {
		t.Fatal("ignored cancellation")
	}
}

func TestSharedMountParser(t *testing.T) {
	mounts, err := parseSharedMounts(bufio.NewScanner(strings.NewReader("1 0 0:1 / / rw - ext4 /dev/root rw\n2 1 0:2 / /mnt/model\\040share rw - nfs4 host:/models rw\n")))
	if err != nil || len(mounts) != 2 || mounts[1].path != "/mnt/model share" || mounts[1].kind != "nfs4" {
		t.Fatalf("mounts=%+v err=%v", mounts, err)
	}
	if _, err := parseSharedMounts(bufio.NewScanner(strings.NewReader("broken"))); err == nil {
		t.Fatal("accepted malformed mount table")
	}
}

func TestSharedDescriptorRejectsNestedMount(t *testing.T) {
	root, err := os.OpenRoot("/")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if f, err := sharedDescriptor(root, "proc", true); err == nil {
		f.Close()
		t.Fatal("crossed proc mount")
	}
}

func TestSharedModelDepthBound(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, strings.Repeat("x/", sharedModelDepthLimit+1))
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	p, err := buildSharedModels(context.Background(), root, []sharedMount{{path: root, kind: "nfs4"}})
	if err != nil || len(p.Issues) != 1 || p.Issues[0].Code != "shared_model_depth_limit" {
		t.Fatalf("depth limit did not produce partial diagnostics: %+v %v", p.Issues, err)
	}
}

func TestAutomaticSharedMountSelection(t *testing.T) {
	table := `1 0 8:1 / / rw - ext4 /dev/root rw
2 1 0:2 / /archive rw - nfs4 server:/share rw
3 1 0:2 / /models rw - nfs4 server:/share rw
4 1 0:3 / /var/lib/kubelet/pods/example/volumes/storage rw - ceph server:/storage rw
5 1 0:4 / /live rw - cifs //server/live rw
6 1 0:5 / /proc/hidden rw - nfs server:/hidden rw
7 1 0:6 / /automount rw - autofs none rw
8 7 0:7 / /automount/models rw - nfs server:/auto rw
9 1 0:8 / /var/lib/docker/volumes/models/_data rw - nfs4 server:/docker rw
10 1 0:9 / /hidden rw - nfs4 server:/hidden rw
11 1 0:10 / /hidden rw - tmpfs tmpfs rw
12 1 0:2 /subdir /subtree rw - nfs4 server:/share rw
`
	mounts, err := parseSharedMounts(bufio.NewScanner(strings.NewReader(table)))
	if err != nil {
		t.Fatal(err)
	}
	dirs, skipped := selectSharedModelDirs(mounts, []string{"/live/Qwen3.8", "relative/model"})
	expected := []string{"/live", "/models", "/var/lib/docker/volumes/models/_data", "/subtree", "/var/lib/kubelet/pods/example/volumes/storage"}
	if strings.Join(dirs, "\n") != strings.Join(expected, "\n") || skipped != 0 {
		t.Fatalf("dirs=%v skipped=%d", dirs, skipped)
	}
	// Prefer the alias referenced by a running process to the model-named alias.
	dirs, _ = selectSharedModelDirs(mounts, []string{"/archive/Qwen3.8"})
	if dirs[0] != "/archive" || strings.Contains(strings.Join(dirs, "\n"), "\n/models") {
		t.Fatalf("hinted alias not selected: %v", dirs)
	}
}

func TestAutomaticSharedMountCap(t *testing.T) {
	mounts := make([]sharedMount, 16)
	for i := range mounts {
		mounts[i] = sharedMount{path: fmt.Sprintf("/share/%02d", i), kind: "nfs4", device: fmt.Sprintf("0:%d", i), root: "/"}
	}
	dirs, skipped := selectSharedModelDirs(mounts, []string{"/share/15/models"})
	if len(dirs) != 12 || skipped != 4 || dirs[0] != "/share/15" {
		t.Fatalf("dirs=%v skipped=%d", dirs, skipped)
	}
}

func TestSharedModelPartialAndHintedInspection(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"a-general/config.json", "z-model/config.json", "denied/config.json"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(filepath.Join(root, "denied/config.json"), 0); err != nil {
		t.Fatal(err)
	}
	deep := filepath.Join(root, strings.Repeat("deep/", sharedModelDepthLimit+1))
	if err := os.MkdirAll(deep, 0700); err != nil {
		t.Fatal(err)
	}
	p, err := buildSharedModelsWithHints(context.Background(), root, []sharedMount{{path: root, kind: "nfs4"}}, []string{filepath.Join(root, "z-model"), filepath.Join(root, "z-model"), "/outside"})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.ModelHeaderPaths) != 2 || p.ModelHeaderPaths[0] != "a-general/config.json" || p.ModelHeaderPaths[1] != "z-model/config.json" {
		t.Fatalf("lost or duplicated evidence: %v", p.ModelHeaderPaths)
	}
	codes := map[string]bool{}
	for _, issue := range p.Issues {
		if issue.Path != "" || strings.Contains(issue.Message, root) {
			t.Fatal("absolute path in diagnostics")
		}
		codes[issue.Code] = true
	}
	if !codes["shared_model_permission_denied"] || !codes["shared_model_depth_limit"] {
		t.Fatalf("issues=%+v", p.Issues)
	}
}

func TestSharedModelEntryLimitKeepsHintedEvidence(t *testing.T) {
	root := t.TempDir()
	unrelated := filepath.Join(root, "unrelated")
	hinted := filepath.Join(root, "models", "Qwen3.8")
	for _, dir := range []string{unrelated, hinted} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(hinted, "config.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < sharedModelEntryLimit; i++ {
		if err := os.WriteFile(filepath.Join(unrelated, fmt.Sprintf("%06d.txt", i)), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	p, err := buildSharedModelsWithHints(context.Background(), root, []sharedMount{{path: root, kind: "nfs4"}}, []string{hinted})
	if err != nil {
		t.Fatal(err)
	}
	if p.modelHeaders["models/Qwen3.8/config.json"] == "" {
		t.Fatal("entry limit lost prioritized model")
	}
	if len(p.Issues) != 1 || p.Issues[0].Code != "shared_model_entry_limit" {
		t.Fatalf("missing entry limit: %+v", p.Issues)
	}
	if p.AdmittedFileCount() > sharedModelEntryLimit {
		t.Fatal("entry limit exceeded")
	}
}

func TestSharedMountRootRevalidation(t *testing.T) {
	mounts := []sharedMount{{path: "/models", kind: "nfs4"}, {path: "/models/hidden", kind: "nfs4"}, {path: "/models/hidden", kind: "tmpfs"}}
	if !isSharedModelMount("/models", mounts) {
		t.Fatal("mounted root not recognized")
	}
	for _, dir := range []string{"/models/child", "/models/hidden", "/models/../models", "/"} {
		if isSharedModelMount(dir, mounts) {
			t.Fatal("unsafe or non-root directory accepted", dir)
		}
	}
}

func TestSharedModelUnreadableBranch(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory access permissions")
	}
	root := t.TempDir()
	denied := filepath.Join(root, "denied")
	if err := os.Mkdir(denied, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "config.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(denied, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(denied, 0700)
	p, err := buildSharedModels(context.Background(), root, []sharedMount{{path: root, kind: "nfs4"}})
	if err != nil {
		t.Fatal(err)
	}
	if p.modelHeaders["config.json"] == "" || len(p.Issues) != 1 || p.Issues[0].Code != "shared_model_permission_denied" {
		t.Fatalf("lost partial evidence: %+v %+v", p.ModelHeaderPaths, p.Issues)
	}
}
