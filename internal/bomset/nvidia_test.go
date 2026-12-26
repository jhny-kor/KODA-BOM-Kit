package bomset

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"koda.local/security-sbom-linux/internal/domainbom"
	"koda.local/security-sbom-linux/internal/localfs"
	"koda.local/security-sbom-linux/internal/model"
	"koda.local/security-sbom-linux/internal/obom"
)

func TestNVIDIAEvidenceSurvivesSplitAndMerge(t *testing.T) {
	ctx := context.Background()
	in, split, merged := t.TempDir(), t.TempDir(), t.TempDir()
	fixture(t, in, false)
	assetRef := "hardware"
	evidence := strings.Repeat("a", 64)
	source := load(t, in, "sbom.cdx.json")
	component := source["components"].([]any)[1].(map[string]any)
	component["name"] = "NVIDIA H100"
	component["properties"] = []map[string]string{
		{"name": "koda:asset:evidence:nvidiaMemoryTotalMiB", "value": "81559"},
		{"name": "koda:asset:evidence:nvidiaObservationSHA256", "value": evidence},
	}
	save := func(name string, value any) {
		t.Helper()
		b, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		write(t, in, name, string(b))
	}
	save("sbom.cdx.json", source)
	source["specVersion"] = "1.7"
	save("sbom.cdx-1.7.json", source)

	modelDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(modelDir, "qwen"), 0700); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(modelDir, "qwen"), "config.json", `{"model_type":"qwen2","architectures":["Qwen2ForCausalLM"],"hidden_size":1024}`)
	plan, err := localfs.Build(ctx, modelDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	models, err := domainbom.DiscoverModels(ctx, plan, "")
	if err != nil {
		t.Fatal(err)
	}
	links := []model.ProcessLink{{
		PID: 42, Executable: "usr/bin/vllm", FilesystemComparable: true, ModelReferences: []string{"qwen"},
		NVIDIAProcessKey: "42/112", NVIDIAModelBinding: "unverified",
		NVIDIADevices: []model.NVIDIADeviceLink{{AssetRef: assetRef, UUID: "GPU-aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", EvidenceSHA256: evidence}},
		ModelRuntime:  &model.ModelRuntime{Engine: "vllm", RequestedContextLength: 65536, ReportedEffectiveContext: 32768, ReportSHA256: evidence},
	}}
	domainbom.MarkNVIDIAModels([]domainbom.ModelDiscovery{models}, links)
	if links[0].NVIDIAModelBinding != "matched" || links[0].NVIDIAModelRef == "" {
		t.Fatalf("unique Qwen model was not linked: %+v", links[0])
	}
	docs := map[string][]byte{}
	if err := domainbom.AddDiscoveredModels(ctx, docs, []domainbom.ModelDiscovery{models}, true); err != nil {
		t.Fatal(err)
	}
	for name, raw := range docs {
		write(t, in, name, string(raw))
	}
	save("collection.json", map[string]string{"schema": "koda-sbom-collection-v1", "status": "completed", "startedAt": "2026-12-26T02:00:00Z"})
	save("context.json", model.Context{Mode: "live-host", Status: "completed", ProcessLinks: links})
	seal(t, in)
	if err := obom.Write(ctx, in, in, true); err != nil {
		t.Fatal(err)
	}
	seal(t, in)
	if err := Split(ctx, in, split, true); err != nil {
		t.Fatal(err)
	}
	seal(t, split)
	if err := Merge(ctx, split, merged, true); err != nil {
		t.Fatal(err)
	}
	for _, spec := range []string{"1.6", "1.7"} {
		for _, check := range []struct {
			dir, kind string
			markers   []string
		}{
			{split, "hbom", []string{"nvidiaMemoryTotalMiB", "81559", evidence}},
			{split, "obom", []string{"koda:gpu:asset-ref", "koda:gpu:model-ref", links[0].NVIDIAModelRef, "42/112"}},
			{split, "aibom", []string{"koda:gpu:asset-ref", "42/112", "reportedEffectiveContextLength", "32768", evidence}},
			{merged, "bom", []string{"nvidiaMemoryTotalMiB", "koda:gpu:model-ref", "reportedEffectiveContextLength", "42/112", evidence}},
		} {
			raw, err := os.ReadFile(filepath.Join(check.dir, check.kind+suffix(spec)))
			if err != nil {
				t.Fatal(err)
			}
			for _, marker := range check.markers {
				if !strings.Contains(string(raw), marker) {
					t.Errorf("%s %s lost %q", check.kind, spec, marker)
				}
			}
		}
	}
}
