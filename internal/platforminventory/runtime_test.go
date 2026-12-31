package platforminventory

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"koda.local/security-sbom-linux/internal/model"
)

func TestNativeCertificateMetadataDoesNotExposeIdentities(t *testing.T) {
	now := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(123456789),
		Subject:      pkix.Name{CommonName: "private-certificate-subject"},
		DNSNames:     []string{"private.internal"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, public, private)
	if err != nil {
		t.Fatal(err)
	}
	pemEntry := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	pemInput := append(append(bytes.Clone(pemEntry), pemEntry...), "unexpected private material"...)
	fp := sha256.Sum256(der)
	encoded := base64.StdEncoding.EncodeToString(der)
	jsonInput, _ := json.Marshal([]string{encoded, encoded, "invalid!base64"})
	for name, fixture := range map[string]struct {
		input []byte
		parse func([]byte, string, time.Time) ([]model.Asset, bool)
	}{
		"pem":  {pemInput, pemCertificates},
		"json": {jsonInput, jsonCertificates},
	} {
		t.Run(name, func(t *testing.T) {
			values, partial := fixture.parse(fixture.input, "system-test-store", now)
			if !partial || len(values) != 1 {
				t.Fatalf("expected one certificate and a partial result, got %d and %t", len(values), partial)
			}
			if values[0].Kind != "cryptographic-asset" || values[0].SHA256 != hex.EncodeToString(fp[:]) {
				t.Fatal("incorrect native certificate observation")
			}
			data, err := json.Marshal(values)
			if err != nil {
				t.Fatal(err)
			}
			for _, prohibited := range []string{"private-certificate-subject", "private.internal", "123456789", encoded, "unexpected private material"} {
				if bytes.Contains(data, []byte(prohibited)) {
					t.Fatal("certificate observation retained non-allowlisted evidence")
				}
			}
			for _, expected := range []string{hex.EncodeToString(fp[:]), "not-evaluated", "Ed25519", "certificateProperties"} {
				if !bytes.Contains(data, []byte(expected)) {
					t.Errorf("certificate metadata omitted %q", expected)
				}
			}
		})
	}
}

func TestNativeRuntimeObservationsAreBoundedAndNameOnly(t *testing.T) {
	processes, partial := processObservations([]nativeProcess{
		{PID: 9, Name: `C:\Users\sensitive\example.exe`},
		{PID: 2, Name: "/Users/sensitive/Example App"},
		{PID: 2, Name: "duplicate"},
		{PID: -1, Name: "negative"},
		{PID: 42, Name: "bad\x1bname"},
		{PID: 43, Name: strings.Repeat("a", maxNativeRuntimeName+1)},
	})
	if !partial || len(processes) != 2 || processes[0].PID != 2 || processes[0].Executable != "Example App" ||
		processes[1].Executable != "example.exe" || processes[0].FilesystemComparable {
		t.Fatalf("unexpected process projection: %+v, partial=%v", processes, partial)
	}
	rows := make([]nativeProcess, maxNativeRuntimeRecords+1)
	for i := range rows {
		rows[i] = nativeProcess{PID: i + 1, Name: "app"}
	}
	if values, partial := processObservations(rows); !partial || len(values) != maxNativeRuntimeRecords {
		t.Fatalf("record cap failed: %d, partial=%t", len(values), partial)
	}
	services, partial := serviceObservations([]nativeService{
		{Name: "com.example.online", State: "running"},
		{Name: "com.example.offline", State: "loaded-not-running"},
		{Name: "com.example.unsupported", State: "enabled"},
		{Name: "C:/path", State: "running"},
	})
	if !partial || len(services) != 2 || services[0].Unit != "com.example.offline" || services[1].State != "running" {
		t.Fatalf("unexpected service projection: %+v, partial=%v", services, partial)
	}
}
