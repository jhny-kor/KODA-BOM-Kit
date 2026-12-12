package collect

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"koda.local/security-sbom-linux/internal/model"
)

func TestAssetRelationshipsPreserveSingleSPDXSource(t *testing.T) {
	const root = "SPDXRef-DocumentRoot-Directory-local-filesystem"
	raw := []byte(`{"relationships":[{"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBES","relatedSpdxElement":"` + root + `"}]}`)
	assets := []model.Asset{
		{ID: "board", Kind: "device", Name: "Board", Source: "fixture"},
		{ID: "driver", ParentID: "board", Kind: "device-driver", Name: "Driver", Source: "fixture"},
	}
	rendered, err := addAssetComponents(raw, "sbom.spdx.json", assets)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Relationships []struct {
			Type   string `json:"relationshipType"`
			Source string `json:"spdxElementId"`
			Target string `json:"relatedSpdxElement"`
		}
	}
	if err := json.Unmarshal(rendered, &doc); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range doc.Relationships {
		got[r.Source+"/"+r.Type] = r.Target
	}
	if len(doc.Relationships) != 3 || got["SPDXRef-DOCUMENT/DESCRIBES"] != root ||
		got[root+"/CONTAINS"] != assetSPDXID("board") || got[assetSPDXID("board")+"/DEPENDS_ON"] != assetSPDXID("driver") {
		t.Fatalf("unexpected SPDX asset relationships: %+v", doc.Relationships)
	}
}

func TestCryptoConsumersAndHardwareDependencies(t *testing.T) {
	assets := []model.Asset{
		{ID: "board", Kind: "device", Name: "Board", Source: "fixture", Properties: map[string]string{"supplier": "Supplier"}},
		{ID: "dimm", Kind: "device", Name: "DIMM", Source: "fixture", ParentID: "board"},
		{ID: "algorithm", Kind: "cryptographic-asset", Name: "SHA256", Source: "fixture", Crypto: json.RawMessage(`{"assetType":"algorithm"}`)},
		{ID: "certificate", Kind: "cryptographic-asset", Name: "Certificate", Source: "fixture", DependsOn: []string{"algorithm"}, Crypto: json.RawMessage(`{"assetType":"certificate","certificateProperties":{"signatureAlgorithmRef":"algorithm"}}`)},
		{ID: "protocol", Kind: "cryptographic-asset", Name: "TLS declaration", Source: "etc/nginx/nginx.conf", DependsOn: []string{"certificate"}, Crypto: json.RawMessage(`{"assetType":"protocol","protocolProperties":{"type":"tls","cryptoRefArray":["certificate"]}}`), Properties: map[string]string{"consumer": "nginx", "configurationPath": "etc/nginx/nginx.conf"}},
	}
	rendered, err := addAssetComponents([]byte(`{}`), "sbom.cdx.json", assets)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Components []struct {
			Ref      string `json:"bom-ref"`
			Supplier *struct{ Name string }
		}
		Services []struct {
			Ref  string `json:"bom-ref"`
			Name string
		}
		Dependencies []struct {
			Ref       string
			DependsOn []string
		}
	}
	if err := json.Unmarshal(rendered, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Services) != 1 || doc.Services[0].Name != "nginx" {
		t.Fatalf("services %+v", doc.Services)
	}
	refs := map[string]bool{}
	for _, c := range doc.Components {
		refs[c.Ref] = true
	}
	for _, s := range doc.Services {
		refs[s.Ref] = true
	}
	links := map[string][]string{}
	for _, d := range doc.Dependencies {
		if !refs[d.Ref] {
			t.Fatal("dangling source")
		}
		links[d.Ref] = d.DependsOn
		for _, ref := range d.DependsOn {
			if !refs[ref] {
				t.Fatal("dangling target")
			}
		}
	}
	if len(links["board"]) != 1 || links["board"][0] != "dimm" || len(links[doc.Services[0].Ref]) != 1 || links[doc.Services[0].Ref][0] != "protocol" {
		t.Fatalf("links %+v", links)
	}
}

func TestCycloneDX17CryptoPropertiesReplaceDeprecatedFields(t *testing.T) {
	sha := strings.Repeat("ab", 32)
	assets := []model.Asset{
		{ID: "ec", Kind: "cryptographic-asset", Name: "ECDSA-P-256", Source: "x509", Crypto: json.RawMessage(`{"assetType":"algorithm","algorithmProperties":{"curve":"P-256","primitive":"signature"}}`)},
		{ID: "brainpool", Kind: "cryptographic-asset", Name: "brainpool", Source: "x509", Crypto: json.RawMessage(`{"assetType":"algorithm","algorithmProperties":{"curve":"brainpoolP256r1","primitive":"signature"}}`)},
		{ID: "ed", Kind: "cryptographic-asset", Name: "Ed25519", Source: "x509", Crypto: json.RawMessage(`{"assetType":"algorithm","algorithmProperties":{"curve":"Ed25519","primitive":"signature"}}`)},
		{ID: "sig", Kind: "cryptographic-asset", Name: "ECDSA-SHA256", Source: "x509", Crypto: json.RawMessage(`{"assetType":"algorithm","algorithmProperties":{"primitive":"signature"}}`)},
		{ID: "key", Kind: "cryptographic-asset", Name: "key", Source: "x509", Crypto: json.RawMessage(`{"assetType":"related-crypto-material","relatedCryptoMaterialProperties":{"algorithmRef":"ec","type":"public-key"}}`)},
		{ID: "cert", Kind: "cryptographic-asset", Name: "X.509 certificate", Source: "a.crt", SHA256: sha, Crypto: json.RawMessage(`{"assetType":"certificate","certificateProperties":{"certificateExtension":"crt","certificateFormat":"X.509","signatureAlgorithmRef":"sig","subjectPublicKeyRef":"key"}}`)},
		{ID: "tls", Kind: "cryptographic-asset", Name: "nginx TLS 1.2 declaration", Source: "nginx.conf", Crypto: json.RawMessage(`{"assetType":"protocol","protocolProperties":{"cipherSuites":[{"name":"AES128-SHA"}],"cryptoRefArray":["cert"],"type":"tls","version":"1.2"}}`)},
		{ID: "odd", Kind: "cryptographic-asset", Name: "odd", Source: "import", Crypto: json.RawMessage(`{"assetType":"certificate","certificateProperties":{"relatedCryptographicAssets":"opaque","signatureAlgorithmRef":"sig"}}`)},
	}
	crypto := func(format string) map[string]string {
		rendered, err := addAssetComponents([]byte(`{}`), format, assets)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Components []struct {
				Ref    string          `json:"bom-ref"`
				Crypto json.RawMessage `json:"cryptoProperties"`
			}
		}
		if err := json.Unmarshal(rendered, &doc); err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, c := range doc.Components {
			var compact bytes.Buffer
			if err := json.Compact(&compact, c.Crypto); err != nil {
				t.Fatal(err)
			}
			got[c.Ref] = compact.String()
		}
		return got
	}
	legacy := crypto("sbom.cdx.json")
	for _, a := range assets {
		if legacy[a.ID] != string(a.Crypto) {
			t.Fatalf("1.6 cryptoProperties changed for %s: %s", a.ID, legacy[a.ID])
		}
	}
	want := map[string]string{
		"ec":        `{"algorithmProperties":{"ellipticCurve":"nist/P-256","primitive":"signature"},"assetType":"algorithm"}`,
		"brainpool": `{"assetType":"algorithm","algorithmProperties":{"curve":"brainpoolP256r1","primitive":"signature"}}`,
		"ed":        `{"assetType":"algorithm","algorithmProperties":{"ellipticCurve":"other/Ed25519","primitive":"signature"}}`,
		"sig":       `{"assetType":"algorithm","algorithmProperties":{"primitive":"signature"}}`,
		"key":       `{"assetType":"related-crypto-material","relatedCryptoMaterialProperties":{"relatedCryptographicAssets":[{"ref":"ec","type":"algorithm"}],"type":"public-key"}}`,
		"cert":      `{"assetType":"certificate","certificateProperties":{"certificateFileExtension":"crt","certificateFormat":"X.509","relatedCryptographicAssets":[{"ref":"sig","type":"algorithm"},{"ref":"key","type":"publicKey"}]}}`,
		"tls":       `{"assetType":"protocol","protocolProperties":{"cipherSuites":[{"name":"AES128-SHA"}],"relatedCryptographicAssets":[{"ref":"cert","type":"certificate"}],"type":"tls","version":"1.2"}}`,
		"odd":       string(assets[7].Crypto),
	}
	got := crypto(CycloneDX17Filename)
	for ref, text := range want {
		var a, b any
		if json.Unmarshal([]byte(text), &a) != nil || json.Unmarshal([]byte(got[ref]), &b) != nil || !reflect.DeepEqual(a, b) {
			t.Fatalf("1.7 cryptoProperties for %s:\n got %s\nwant %s", ref, got[ref], text)
		}
	}
}
