//go:build linux

package localfs

import (
	"bufio"
	"context"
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
	mounts := []sharedMount{{root, "nfs4"}, {filepath.Join(root, "nested"), "tmpfs"}}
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
		if _, err := buildSharedModels(context.Background(), root, []sharedMount{{root, kind}}); err == nil {
			t.Fatal("accepted", kind)
		}
	}
	if _, err := buildSharedModels(context.Background(), "/proc", []sharedMount{{"/", "nfs4"}}); err == nil {
		t.Fatal("accepted proc")
	}
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(root, alias); err != nil {
		t.Fatal(err)
	}
	if _, err := buildSharedModels(context.Background(), alias, []sharedMount{{alias, "nfs4"}}); err == nil {
		t.Fatal("accepted root symlink")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := buildSharedModels(ctx, root, []sharedMount{{root, "nfs4"}}); err == nil {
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
	if _, err := buildSharedModels(context.Background(), root, []sharedMount{{root, "nfs4"}}); err == nil {
		t.Fatal("depth limit ignored")
	}
}
