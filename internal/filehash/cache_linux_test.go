package filehash

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeTestKeys(t *testing.T) (string, string) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	privatePath, publicPath := filepath.Join(dir, "private.pem"), filepath.Join(dir, "public.pem")
	pkcs8, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(privatePath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(publicPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}), 0600); err != nil {
		t.Fatal(err)
	}
	return privatePath, publicPath
}

func openTestCache(t *testing.T, dir, priv, pub string) *Cache {
	t.Helper()
	cache, err := OpenCache(dir, priv, pub, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cache.Close() })
	return cache
}

func cacheableTestDir(t *testing.T) string {
	t.Helper()
	for _, base := range []string{t.TempDir(), "/dev/shm"} {
		dir, err := os.MkdirTemp(base, "koda-filehash-")
		if err != nil {
			continue
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		f, err := os.CreateTemp(dir, "fs-check")
		if err != nil {
			t.Fatal(err)
		}
		supported := cacheableFS(f)
		f.Close()
		if supported {
			return dir
		}
	}
	t.Skip("no filesystem supporting completed model hash checkpoints")
	return ""
}

func TestModelHashResumesCompletedFilesAndRejectsTamperedCheckpoints(t *testing.T) {
	weights := cacheableTestDir(t)
	name := filepath.Join(weights, "complete.safetensors")
	interrupted := filepath.Join(weights, "interrupted.safetensors")
	for path, content := range map[string]string{name: "first", interrupted: "second"} {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cachePath := filepath.Join(t.TempDir(), "cache")
	private, public := writeTestKeys(t)
	cache := openTestCache(t, cachePath, private, public)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	session := newTestSession(t, Options{Cache: cache, Progress: func(p Progress) {
		if p.Label == filepath.Base(interrupted) && p.Source == "" {
			cancel()
		}
	}})
	got, err := hashPath(t, ctx, session, name)
	requireHash(t, got, err, SourceRead, "first")
	if _, err := hashPath(t, ctx, session, interrupted); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want cancelled hash", err)
	}
	cache = openTestCache(t, cachePath, private, public)
	resumed := newTestSession(t, Options{Cache: cache})
	got, err = hashPath(t, context.Background(), resumed, name)
	requireHash(t, got, err, SourceCache, "first")
	got, err = hashPath(t, context.Background(), resumed, interrupted)
	requireHash(t, got, err, SourceRead, "second")
	info, err := os.Stat(name)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := identityOf(info)
	path := filepath.Join(cachePath, cache.recordName(id))
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var record signedCheckpoint
	if err = json.Unmarshal(raw, &record); err != nil {
		t.Fatal(err)
	}
	if got := cache.lookup(id, record.Value.CompletedAt.Add(2*time.Hour)); got != "" {
		t.Fatal("expired checkpoint accepted")
	}
	originalBoot := cache.boot
	cache.boot += "-different"
	if err := os.WriteFile(filepath.Join(cachePath, cache.recordName(id)), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if got := cache.lookup(id, time.Now()); got != "" {
		t.Fatal("checkpoint accepted from another boot")
	}
	cache.boot = originalBoot
	record.Signature[0] ^= 1
	raw, err = json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	got, err = hashPath(t, context.Background(), newTestSession(t, Options{Cache: cache}), name)
	requireHash(t, got, err, SourceRead, "first")
	if err = os.WriteFile(name, []byte("third"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Chtimes(name, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	got, err = hashPath(t, context.Background(), newTestSession(t, Options{Cache: cache}), name)
	requireHash(t, got, err, SourceRead, "third")
}
