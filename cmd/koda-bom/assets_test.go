package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"koda.local/security-sbom-linux/internal/model"
	"koda.local/security-sbom-linux/internal/platforminventory"
)

func TestPlatformInventorySPDXOutput(t *testing.T) {
	options := assetInventoryOptions{output: t.TempDir(), format: "spdx"}
	assets := []model.Asset{{ID: "fixture-os", Kind: "operating-system", Name: "Fixture OS", Source: "fixture"}}
	runtime := platforminventory.RuntimeEvidence{Platform: "windows"}
	dir, _, err := publishAssetInventory(t.Context(), options, time.Now().UTC(), assets, nil, &runtime)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"sbom.spdx.json", "platform-inventory.json", "collection.json", "assets.json", "SHA256SUMS"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"boms", "bom.cdx.json", "obom.cdx.json", "sbom.cdx.json"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("SPDX-only collection unexpectedly published %s: %v", name, err)
		}
	}
}

func TestPlatformInventoryModelDirectoryEvidence(t *testing.T) {
	modelDir := filepath.Join(t.TempDir(), "models--fixture--tiny")
	if err := os.Mkdir(modelDir, 0700); err != nil {
		t.Fatal(err)
	}
	config := `{"model_type":"qwen2","architectures":["Qwen2ForCausalLM"]}`
	if err := os.WriteFile(filepath.Join(modelDir, "config.json"), []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	options := assetInventoryOptions{
		cyclonedx17: true, separateBOMs: true,
		domain: domainFlags{modelDirs: stringsFlag{modelDir}},
	}
	docs, discoveries, _, err := options.collectDomainProfiles(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(discoveries) != 1 {
		t.Fatalf("collected %d model directory observations, want 1", len(discoveries))
	}
	for name, wantSpec := range map[string]string{"aibom.cdx.json": "1.6", "aibom.cdx-1.7.json": "1.7"} {
		var doc struct {
			SpecVersion string `json:"specVersion"`
			Components  []struct{ Name, Type string }
		}
		if err := json.Unmarshal(docs[name], &doc); err != nil {
			t.Fatal(err)
		}
		if doc.SpecVersion != wantSpec || len(doc.Components) != 1 || doc.Components[0].Type != "machine-learning-model" {
			t.Fatalf("unexpected %s: %s, %+v", name, doc.SpecVersion, doc.Components)
		}
	}
	if !strings.Contains(string(docs["saasbom.cdx.json"]), "no-evidence") {
		t.Fatal("missing SaaS evidence state")
	}
}
