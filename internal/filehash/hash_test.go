//go:build linux || darwin

package filehash

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func newTestSession(t *testing.T, options Options) *Session {
	t.Helper()
	options.BufferBytes = 4096
	options.CPUPercent = 100
	s, err := New(options)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func hashPath(t *testing.T, ctx context.Context, session *Session, name string) (Result, error) {
	t.Helper()
	f, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	return session.Hash(ctx, f, st, func() (os.FileInfo, error) { return os.Lstat(name) }, filepath.Base(name))
}

func requireHash(t *testing.T, result Result, err error, source, content string) {
	t.Helper()
	sum := sha256.Sum256([]byte(content))
	want := Result{SHA256: hex.EncodeToString(sum[:]), Source: source}
	if err != nil || result != want {
		t.Fatalf("got %+v (%v), want %+v", result, err, want)
	}
}

func TestModelHashReusesHardlinksButRereadsAChangedFile(t *testing.T) {
	name := filepath.Join(t.TempDir(), "weight.safetensors")
	link := name + ".alias"
	if err := os.WriteFile(name, []byte("first"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(name, link); err != nil {
		t.Fatal(err)
	}
	session := newTestSession(t, Options{})
	ctx := context.Background()
	got, err := hashPath(t, ctx, session, name)
	requireHash(t, got, err, SourceRead, "first")
	got, err = hashPath(t, ctx, session, link)
	requireHash(t, got, err, SourceSession, "first")
	before, err := os.Stat(name)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(name, []byte("other"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Chtimes(name, before.ModTime(), before.ModTime()); err != nil {
		t.Fatal(err)
	}
	got, err = hashPath(t, ctx, session, link)
	requireHash(t, got, err, SourceRead, "other")
}

func TestModelHashRejectsPathReplacement(t *testing.T) {
	name := filepath.Join(t.TempDir(), "weight.safetensors")
	content := []byte("same contents")
	if err := os.WriteFile(name, content, 0600); err != nil {
		t.Fatal(err)
	}
	session := newTestSession(t, Options{Progress: func(p Progress) {
		if p.Source != "" {
			return
		}
		if err := os.Rename(name, name+".old"); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, content, 0600); err != nil {
			t.Fatal(err)
		}
	}})
	result, err := hashPath(t, context.Background(), session, name)
	if err == nil || result != (Result{}) || len(session.completed) > 0 {
		t.Fatalf("replacement accepted: %+v %v", result, err)
	}
}
