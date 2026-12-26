package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"koda.local/security-sbom-linux/internal/resultsign"
)

func TestOfflineSignatureCommandsRecordRunningCollector(t *testing.T) {
	dir, keys := t.TempDir(), t.TempDir()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	priDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	priPath, pubPath := filepath.Join(keys, "private.pem"), filepath.Join(keys, "public.pem")
	report := []byte(`{"schema":"koda-sbom-collection-v1","tool":{"version":"0.1.15"}}`)
	for name, raw := range map[string][]byte{
		priPath:                               pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priDER}),
		pubPath:                               pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}),
		filepath.Join(dir, "collection.json"): report,
		filepath.Join(dir, "SHA256SUMS"):      fmt.Appendf(nil, "%x  collection.json\n", sha256.Sum256(report)),
	} {
		if err := os.WriteFile(name, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if code := run([]string{"sign", "--input", dir, "--private-key", priPath}); code != 0 {
		t.Fatalf("sign exited %d", code)
	}
	if code := run([]string{"verify", "--input", dir, "--public-key", pubPath}); code != 0 {
		t.Fatalf("verify exited %d", code)
	}
	raw, err := os.ReadFile(filepath.Join(dir, resultsign.SignatureFilename))
	if err != nil {
		t.Fatal(err)
	}
	var receipt struct{ Payload resultsign.Payload }
	if err := json.Unmarshal(raw, &receipt); err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(executable)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	digest := sha256.New()
	if _, err := io.Copy(digest, f); err != nil {
		t.Fatal(err)
	}
	if receipt.Payload.Signer.Version != version || receipt.Payload.Signer.ExecutableSHA256 != fmt.Sprintf("%x", digest.Sum(nil)) {
		t.Fatalf("collector evidence missing: %+v", receipt.Payload.Signer)
	}
}
