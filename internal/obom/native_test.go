package obom

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"koda.local/security-sbom-linux/internal/model"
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

func TestNativeOBOMObservedPIDRelationships(t *testing.T) {
	evidence := platforminventory.RuntimeEvidence{
		Platform: "darwin", ProcessSource: "ps", ServiceSource: "launchctl", SocketSource: "lsof",
		Processes:   []model.ProcessLink{{PID: 42, Executable: "example"}},
		Services:    []model.Service{{Unit: "com.example", State: "running"}},
		ServicePIDs: map[string]int{"com.example": 42},
		Sockets:     []platforminventory.NativeSocket{{PID: 42, Protocol: "tcp", Port: 8080, BindScope: "loopback"}, {PID: 99, Protocol: "udp", Port: 53, BindScope: "wildcard"}},
	}
	out := t.TempDir()
	if err := WriteNative(context.Background(), out, evidence, "2026-11-03T11:00:00Z", "", "partial", true); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"obom.cdx.json", "obom.cdx-1.7.json"} {
		raw, err := os.ReadFile(filepath.Join(out, file))
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Metadata     struct{ Component component }
			Components   []component
			Services     []service
			Dependencies []dependency
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		refs := map[string]bool{doc.Metadata.Component.Ref: true}
		for _, c := range doc.Components {
			refs[c.Ref] = true
		}
		for _, s := range doc.Services {
			refs[s.Ref] = true
			if len(s.Endpoints) != 0 {
				t.Fatal("native sockets expose endpoints")
			}
		}
		edges := 0
		for _, d := range doc.Dependencies {
			if !refs[d.Ref] {
				t.Fatal("missing edge source")
			}
			for _, r := range d.DependsOn {
				if !refs[r] {
					t.Fatal("dangling PID edge")
				}
				edges++
			}
		}
		if len(doc.Components) != 1 || len(doc.Services) != 3 || edges != 6 {
			t.Fatalf("missing observed associations: components=%d services=%d edges=%d", len(doc.Components), len(doc.Services), edges)
		}
	}
	evidence.Sockets[0].BindScope = "192.0.2.1"
	if err := WriteNative(context.Background(), t.TempDir(), evidence, "2026-11-03T11:00:00Z", "", "partial", false); err == nil {
		t.Fatal("invalid socket scope accepted")
	}
}
