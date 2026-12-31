package localfs

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLargeModelAdmissionKeepsFullReadBoundAndFileBudget(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"model.safetensors", "excluded.gguf", "other.bin"} {
		f, err := os.Create(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		err = f.Truncate(3 << 30)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("model.safetensors", filepath.Join(root, "alias.safetensors")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("excluded.gguf", filepath.Join(root, "excluded-alias.gguf")); err != nil {
		t.Fatal(err)
	}
	p, err := BuildWithOptions(context.Background(), root, []string{"/excluded.gguf"}, Options{MaxFiles: 1})
	if err != nil {
		t.Fatal(err)
	}
	if p.AdmittedFileCount() != 1 || len(p.Paths) != 0 || len(p.ModelHeaderPaths) != 2 {
		t.Fatalf("unexpected admission: %+v", p)
	}
	r, err := p.OpenRoot()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, name := range []string{"model.safetensors", "alias.safetensors"} {
		if f, _, err := p.OpenIndexedRegular(r, name); err == nil {
			f.Close()
			t.Fatal("full read admitted", name)
		}
		f, info, err := p.OpenModelHeader(r, name)
		if err != nil {
			t.Fatal(err)
		}
		f.Close()
		if info.Size() != 3<<30 {
			t.Fatal(info.Size())
		}
	}
	for _, name := range []string{"excluded.gguf", "excluded-alias.gguf", "other.bin"} {
		if f, _, err := p.OpenModelHeader(r, name); err == nil {
			f.Close()
			t.Fatal("excluded path admitted", name)
		}
	}
	_, err = BuildWithOptions(context.Background(), root, []string{"/excluded.gguf"}, Options{MaxFiles: 1, FilesAlreadyCounted: 1})
	var limit *FileLimitError
	if !errors.As(err, &limit) || limit.Observed != 2 {
		t.Fatalf("file budget: %v", err)
	}
	// Replacing an admitted canonical file with an escaping symlink must fail.
	if err = os.Remove(filepath.Join(root, "model.safetensors")); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(filepath.Join(t.TempDir(), "outside"), filepath.Join(root, "model.safetensors")); err != nil {
		t.Fatal(err)
	}
	if f, _, err := p.OpenModelHeader(r, "alias.safetensors"); err == nil {
		f.Close()
		t.Fatal("replacement symlink admitted")
	}
}

func TestDedicatedOllamaLargeBlobAdmission(t *testing.T) {
	root := t.TempDir()
	name := "blobs/sha256-" + strings.Repeat("a", 64)
	if err := os.MkdirAll(filepath.Join(root, "blobs"), 0700); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(root, name))
	if err != nil {
		t.Fatal(err)
	}
	err = f.Truncate(3 << 30)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	p, err := Build(context.Background(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.ModelHeaderPaths) != 1 {
		t.Fatalf("large dedicated Ollama blob missing: %+v", p.ModelHeaderPaths)
	}
}

func TestLargeHFShardLinkAdmission(t *testing.T) {
	root := filepath.Join(t.TempDir(), "models--owner--model")
	blob := "blobs/" + strings.Repeat("b", 64)
	shard := "snapshots/revision/model-00001-of-00002.safetensors"
	for _, name := range []string{blob, shard} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0700); err != nil {
			t.Fatal(err)
		}
	}
	f, err := os.Create(filepath.Join(root, blob))
	if err != nil {
		t.Fatal(err)
	}
	err = f.Truncate(3 << 30)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../"+blob, filepath.Join(root, shard)); err != nil {
		t.Fatal(err)
	}
	p, err := Build(context.Background(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.ModelHeaderPaths) != 2 || p.AdmittedFileCount() != 1 {
		t.Fatalf("shard header admission: %+v", p.ModelHeaderPaths)
	}
	r, err := p.OpenRoot()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	f, info, err := p.OpenModelHeader(r, shard)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if info.Size() != 3<<30 {
		t.Fatal(info.Size())
	}
}
