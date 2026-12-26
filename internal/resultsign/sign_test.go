package resultsign

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func putFile(t *testing.T, root, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func keys(t *testing.T) (private, public string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	return putFile(t, dir, "organization.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})),
		putFile(t, dir, "organization.pub", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}))
}

func writeSums(t *testing.T, root string, names ...string) {
	t.Helper()
	var lines []string
	for _, name := range names {
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, fmt.Sprintf("%x  %s", sha256.Sum256(raw), name))
	}
	slices.Sort(lines)
	putFile(t, root, sumsFile, []byte(strings.Join(lines, "\n")+"\n"))
}

func results(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	putFile(t, dir, "collection.json", []byte(`{"schema":"koda-sbom-collection-v1","tool":{"version":"0.1.15"},"containers":[{"output":"containers/test"}]}`))
	putFile(t, dir, "sbom.cdx.json", []byte("{}"))
	putFile(t, dir, "containers/test/collection.json", []byte(`{"schema":"koda-sbom-container-collection-v1"}`))
	putFile(t, dir, "containers/test/sbom.cdx.json", []byte("{ }"))
	putFile(t, dir, "legacy/nested/증거.json", []byte("independently unlisted nested evidence"))
	if err := os.MkdirAll(filepath.Join(dir, "legacy", "empty"), 0700); err != nil {
		t.Fatal(err)
	}
	writeSums(t, dir, "collection.json", "sbom.cdx.json")
	writeSums(t, filepath.Join(dir, "containers", "test"), "collection.json", "sbom.cdx.json")
	return dir
}

var testSigner = CollectorEvidence{Version: "0.1.16", ExecutableSHA256: strings.Repeat("1", 64)}

func TestSignAndVerifyAllPathsWithExternalTrust(t *testing.T) {
	ctx := context.Background()
	dir := results(t)
	prv, pub := keys(t)
	_, wrong := keys(t)
	if err := Sign(ctx, dir, prv, testSigner); err != nil {
		t.Fatal(err)
	}
	p, err := Verify(ctx, dir, pub)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := os.ReadFile(filepath.Join(dir, sumsFile))
	if err != nil || p.Signer != testSigner || p.Algorithm != "Ed25519" ||
		p.Tree.Files != 7 || p.Tree.Directories != 5 ||
		p.Tree.RootManifestSHA256 != fmt.Sprintf("%x", sha256.Sum256(manifest)) {
		t.Fatalf("verification evidence %+v: %v", p, err)
	}
	if _, err := Verify(ctx, dir, wrong); err == nil {
		t.Fatal("accepted another organization key")
	}
	if _, err := Verify(ctx, dir, prv); err == nil {
		t.Fatal("private key accepted as public trust")
	}
	before, err := os.ReadFile(filepath.Join(dir, SignatureFilename))
	if err != nil {
		t.Fatal(err)
	}
	if err := Sign(ctx, dir, prv, testSigner); err == nil {
		t.Fatal("existing signature was overwritten")
	}
	after, err := os.ReadFile(filepath.Join(dir, SignatureFilename))
	if err != nil || string(before) != string(after) {
		t.Fatalf("exclusive publishing altered the signature: %v", err)
	}
}

func TestVerifyRejectsChangesInAnyPartOfTheResult(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []string{"listed file", "unlisted nested file", "extra root file", "extra nested file", "missing child", "missing empty directory", "extra empty directory", "signature JSON", "symlink"} {
		t.Run(tc, func(t *testing.T) {
			dir := results(t)
			prv, pub := keys(t)
			if err := Sign(ctx, dir, prv, testSigner); err != nil {
				t.Fatal(err)
			}
			var err error
			switch tc {
			case "listed file":
				putFile(t, dir, "containers/test/sbom.cdx.json", []byte("changed"))
			case "unlisted nested file":
				putFile(t, dir, "legacy/nested/증거.json", []byte("changed"))
			case "extra root file":
				putFile(t, dir, "unexpected.json", []byte("{}"))
			case "extra nested file":
				putFile(t, dir, "legacy/nested/extra.json", []byte("{}"))
			case "missing child":
				err = os.RemoveAll(filepath.Join(dir, "containers/test"))
			case "missing empty directory":
				err = os.Remove(filepath.Join(dir, "legacy/empty"))
			case "extra empty directory":
				err = os.Mkdir(filepath.Join(dir, "legacy/extra"), 0700)
			case "signature JSON":
				var orig []byte
				orig, err = os.ReadFile(filepath.Join(dir, SignatureFilename))
				if err == nil {
					putFile(t, dir, SignatureFilename, []byte(strings.Replace(string(orig), testSigner.Version, "0.1.99", 1)))
				}
			case "symlink":
				p := filepath.Join(dir, "legacy", "nested", "증거.json")
				target := filepath.Join(t.TempDir(), "outside.json")
				if err = os.Rename(p, target); err == nil {
					if err := os.Symlink(target, p); err != nil {
						t.Skipf("symlink unavailable: %v", err)
					}
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Verify(ctx, dir, pub); err == nil {
				t.Fatal("tampered directory verified")
			}
		})
	}
}

func TestSignRefusesInconsistentManifestsAndInTreeKeys(t *testing.T) {
	for _, tc := range []string{"nested mismatch", "unlisted child file", "missing declared child", "missing split BOMs", "checksum traversal", "copied key", "hardlinked key", "selected in-tree key"} {
		t.Run(tc, func(t *testing.T) {
			dir := results(t)
			priv, pub := keys(t)
			switch tc {
			case "nested mismatch":
				putFile(t, dir, "containers/test/sbom.cdx.json", []byte("changed"))
			case "unlisted child file":
				putFile(t, dir, "containers/test/extra.json", []byte("{}"))
			case "missing declared child":
				if err := os.RemoveAll(filepath.Join(dir, "containers", "test")); err != nil {
					t.Fatal(err)
				}
			case "missing split BOMs":
				putFile(t, dir, "bom.cdx.json", []byte("{}"))
				writeSums(t, dir, "collection.json", "sbom.cdx.json", "bom.cdx.json")
			case "checksum traversal":
				raw, err := os.ReadFile(filepath.Join(dir, sumsFile))
				if err != nil {
					t.Fatal(err)
				}
				raw = append(raw, []byte(strings.Repeat("a", 64)+"  ../escape\n")...)
				putFile(t, dir, sumsFile, raw)
			case "copied key":
				raw, err := os.ReadFile(pub)
				if err != nil {
					t.Fatal(err)
				}
				// The key header starts before a hashing buffer boundary.
				padding := strings.Repeat("x", readBufferBytes+pemOverlapBytes-10) + "\n"
				putFile(t, dir, "legacy/nested/unlisted", append([]byte(padding), raw...))
			case "hardlinked key":
				if err := os.Link(priv, filepath.Join(dir, "legacy/nested/unlisted")); err != nil {
					t.Skipf("hard link unavailable: %v", err)
				}
			case "selected in-tree key":
				raw, err := os.ReadFile(priv)
				if err != nil {
					t.Fatal(err)
				}
				priv = putFile(t, dir, "legacy/nested/organization.pem", raw)
			}
			if err := Sign(context.Background(), dir, priv, testSigner); err == nil {
				t.Fatal("inconsistent or unsafe snapshot was signed")
			}
			if _, err := os.Lstat(filepath.Join(dir, SignatureFilename)); !os.IsNotExist(err) {
				t.Fatalf("unexpected signature exists: %v", err)
			}
		})
	}
}
