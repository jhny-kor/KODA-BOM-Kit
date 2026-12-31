package bomset

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"koda.local/security-sbom-linux/internal/model"
	"koda.local/security-sbom-linux/internal/obom"
	"koda.local/security-sbom-linux/internal/platforminventory"
)

func nativeFixture(t *testing.T, dir string, evidence platforminventory.RuntimeEvidence, includeCert bool) {
	t.Helper()
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, spec := range []string{"1.6", "1.7"} {
		crypto := ""
		if includeCert {
			crypto = `,{"type":"cryptographic-asset","name":"X.509 certificate","bom-ref":"public-cert","cryptoProperties":{"assetType":"certificate","certificateProperties":{"certificateFormat":"X.509"}}}`
		}
		write(t, dir, "sbom"+suffix(spec), fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":%q,"version":1,
			"metadata":{"component":{"type":"application","name":"inventory","bom-ref":"inventory-root"},
			"properties":[{"name":"koda:platform:inventory","value":%q}]},
			"components":[{"type":"application","name":"program","bom-ref":"app"},
				{"type":"device","name":"system","bom-ref":"board"}%s],
			"dependencies":[{"ref":"inventory-root","dependsOn":["app","board"]}],
			"compositions":[{"aggregate":"complete","assemblies":["app","board"]}]}`, spec, evidence.Platform, crypto))
	}
	writeNativeEvidence(t, dir, evidence)
	if err := obom.WriteNative(context.Background(), dir, evidence, "2026-11-03T11:00:00Z", "0.2.2", "partial", true); err != nil {
		t.Fatal(err)
	}
	seal(t, dir)
}

func writeNativeEvidence(t *testing.T, dir string, evidence platforminventory.RuntimeEvidence) {
	t.Helper()
	raw, err := json.MarshalIndent(evidence, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	write(t, dir, nativeEvidenceFilename, string(raw)+"\n")
}

func nativeTestProperty(doc map[string]any, name string) string {
	metadata := doc["metadata"].(map[string]any)
	for _, item := range metadata["properties"].([]any) {
		p := item.(map[string]any)
		if p["name"] == name {
			return p["value"].(string)
		}
	}
	return ""
}

func TestNativeSplitMerge(t *testing.T) {
	for _, evidence := range []platforminventory.RuntimeEvidence{
		{Platform: "darwin", ProcessSource: "macos-ps", ServiceSource: "macos-launchctl-current-domain",
			Processes: []model.ProcessLink{{PID: 42, Executable: "/Users/test/private/daemon"}},
			Services:  []model.Service{{Unit: "example.launchd", State: "loaded-not-running"}}},
		{Platform: "windows", ProcessSource: "windows-get-process", ServiceSource: "windows-get-service",
			Processes: []model.ProcessLink{{PID: 42, Executable: `D:\Users\test\private\daemon`}},
			Services:  []model.Service{{Unit: "ExampleService", State: "stopped"}}},
	} {
		t.Run(evidence.Platform, func(t *testing.T) {
			ctx := context.Background()
			in, split, merged := filepath.Join(t.TempDir(), "collection & evidence"), t.TempDir(), t.TempDir()
			cert := evidence.Platform == "windows"
			nativeFixture(t, in, evidence, cert)
			if err := Split(ctx, in, split, true); err != nil {
				t.Fatal(err)
			}
			seal(t, split)
			if err := Merge(ctx, split, merged, true); err != nil {
				t.Fatal(err)
			}
			for _, spec := range []string{"1.6", "1.7"} {
				cryptoStatus, cryptoAggregate := "no-evidence", "unknown"
				if cert {
					cryptoStatus, cryptoAggregate = "observed", "incomplete"
				}
				for kind, expected := range map[string][2]string{
					"sbom": {"observed", "incomplete"}, "hbom": {"observed", "incomplete"}, "cbom": {cryptoStatus, cryptoAggregate},
				} {
					profile := load(t, split, kind+suffix(spec))
					got := nativeTestProperty(profile, "koda:bom:profile-status")
					aggregate := profile["compositions"].([]any)[0].(map[string]any)["aggregate"]
					if got != expected[0] || aggregate != expected[1] {
						t.Fatalf("%s %s has %q status and %q composition", kind, spec, got, aggregate)
					}
				}
				ops := load(t, split, "obom"+suffix(spec))
				proc := findTestRef(ops, "components", "daemon", "42")
				service := findTestRef(ops, "services", evidence.Services[0].Unit, "")
				if proc == "" || service == "" {
					t.Fatalf("missing native process or service in %s", spec)
				}
				edges := ops["dependencies"].([]any)
				if len(edges) != 1 {
					t.Fatalf("native operations invented relationships: %v", edges)
				}
				children := edges[0].(map[string]any)["dependsOn"].([]any)
				if len(children) != 2 || !slices.Contains(children, any(proc)) || !slices.Contains(children, any(service)) {
					t.Fatalf("native host membership missing: %v", children)
				}
				all := load(t, merged, "bom"+suffix(spec))
				if findTestRef(all, "components", "daemon", "42") != proc ||
					findTestRef(all, "services", evidence.Services[0].Unit, "") != service ||
					(findTestRef(all, "components", "X.509 certificate", "") != "") != cert {
					t.Fatalf("native operations or public certificate lost in %s", spec)
				}
			}
		})
	}
}

func TestNativeEvidenceMustMatchRecordedOperations(t *testing.T) {
	for _, mutate := range []string{"remove", "change-checksum", "change-evidence", "duplicate-field", "missing-companion"} {
		t.Run(mutate, func(t *testing.T) {
			in, out := filepath.Join(t.TempDir(), "collection"), t.TempDir()
			evidence := platforminventory.RuntimeEvidence{Platform: "windows", ProcessSource: "windows-get-process",
				Processes: []model.ProcessLink{{PID: 42, Executable: "daemon.exe"}}}
			nativeFixture(t, in, evidence, true)
			switch mutate {
			case "remove":
				if err := os.Remove(filepath.Join(in, nativeEvidenceFilename)); err != nil {
					t.Fatal(err)
				}
			case "change-checksum", "change-evidence":
				evidence.Processes[0].PID++
				writeNativeEvidence(t, in, evidence)
			case "duplicate-field":
				write(t, in, nativeEvidenceFilename, `{"platform":"darwin","platform":"windows"}`)
			case "missing-companion":
				if err := os.Remove(filepath.Join(in, "obom.cdx-1.7.json")); err != nil {
					t.Fatal(err)
				}
			}
			if mutate != "change-checksum" {
				seal(t, in)
			}
			if err := Split(context.Background(), in, out, true); err == nil {
				t.Fatal("split accepted changed or missing native evidence")
			}
			files, err := os.ReadDir(out)
			if err != nil || len(files) != 0 {
				t.Fatalf("failed split left output: %v (%v)", files, err)
			}
		})
	}
}

func TestNativeMergeRejectsResealedProfileRelationships(t *testing.T) {
	ctx := context.Background()
	in, split := filepath.Join(t.TempDir(), "collection"), t.TempDir()
	evidence := platforminventory.RuntimeEvidence{Platform: "darwin", ProcessSource: "macos-ps",
		Processes: []model.ProcessLink{{PID: 42, Executable: "daemon"}}}
	nativeFixture(t, in, evidence, false)
	if err := Split(ctx, in, split, false); err != nil {
		t.Fatal(err)
	}
	doc := load(t, split, "obom.cdx.json")
	doc["dependencies"] = []any{}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	write(t, split, "obom.cdx.json", string(raw))
	original, err := os.ReadFile(filepath.Join(split, ManifestFilename))
	if err != nil {
		t.Fatal(err)
	}
	var set manifest
	if err := json.Unmarshal(original, &set); err != nil {
		t.Fatal(err)
	}
	for i, p := range set.Versions[0].Profiles {
		if p.Kind == "obom" {
			set.Versions[0].Profiles[i].SHA256 = fmt.Sprintf("%x", sha256.Sum256(raw))
		}
	}
	updated, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	write(t, split, ManifestFilename, string(updated))
	seal(t, split)
	if err := Merge(ctx, split, t.TempDir(), false); err == nil || !strings.Contains(err.Error(), "profile relationships") {
		t.Fatalf("unexpected merge result: %v", err)
	}
}
