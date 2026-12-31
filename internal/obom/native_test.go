package obom

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"koda.local/security-sbom-linux/internal/platforminventory"
)

func TestNativeOBOMWithoutObservations(t *testing.T) {
	ctx := context.Background()
	out := t.TempDir()
	evidence := platforminventory.RuntimeEvidence{Platform: "darwin", ProcessSource: "macos-ps"}
	if err := WriteNative(ctx, out, evidence, "2026-11-03T11:00:00Z", "", "partial", false); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(out, "obom.cdx.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Metadata struct {
			Properties []property
		}
		Components   []component
		Services     []service
		Dependencies []dependency
		Compositions []struct{ Aggregate string }
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Components)+len(doc.Services)+len(doc.Dependencies) != 0 ||
		len(doc.Compositions) != 1 || doc.Compositions[0].Aggregate != "unknown" {
		t.Fatalf("zero observations must have unknown coverage: %+v", doc)
	}
	props := map[string]string{}
	for _, p := range doc.Metadata.Properties {
		props[p.Name] = p.Value
	}
	if props["koda:obom:process-observation-status"] != "none-observed" || props["koda:obom:service-observation-status"] != "not-collected" {
		t.Fatalf("collector availability was not retained: %v", props)
	}
}

func TestNativeOBOMKeepsExistingOutputOnCompanionConflict(t *testing.T) {
	out := t.TempDir()
	companion := filepath.Join(out, "obom.cdx-1.7.json")
	if err := os.WriteFile(companion, []byte("caller owned"), 0600); err != nil {
		t.Fatal(err)
	}
	evidence := platforminventory.RuntimeEvidence{Platform: "windows"}
	if err := WriteNative(context.Background(), out, evidence, "2026-11-03T11:00:00Z", "", "partial", true); err == nil {
		t.Fatal("overwrote existing companion")
	}
	if _, err := os.Stat(filepath.Join(out, "obom.cdx.json")); !os.IsNotExist(err) {
		t.Fatalf("failed export left new output: %v", err)
	}
	raw, err := os.ReadFile(companion)
	if err != nil || string(raw) != "caller owned" {
		t.Fatalf("failed export changed existing output: %v", err)
	}
}
