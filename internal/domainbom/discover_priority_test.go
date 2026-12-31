package domainbom

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"koda.local/security-sbom-linux/internal/model"
)

func TestModelDiscoveryAfterUnrelatedConfigBudget(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 2050; i++ {
		modelFixture(t, root, fmt.Sprintf("a-noise/%04d/config.json", i), `{"theme":"dark"}`)
	}
	modelFixture(t, root, "z-models/Qwen3.8/config.json", `{"model_type":"qwen3_8","architectures":["QwenForCausalLM"],"hidden_size":4096}`)
	modelFixture(t, root, "z-models/Qwen3.8/model.safetensors.index.json", `{"weight_map":{"layer":"model-00001-of-00001.safetensors"}}`)
	b, err := os.ReadFile(fixture("model.safetensors"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "z-models/Qwen3.8/model-00001-of-00001.safetensors"), b, 0600); err != nil {
		t.Fatal(err)
	}
	d, err := DiscoverModels(context.Background(), testPlan(t, root, nil), "")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range d.Components {
		if c["name"] == "Qwen3.8" {
			if d.Artifacts.MetadataObservedPaths != 1 {
				t.Fatalf("missing shard: %+v", d.Artifacts)
			}
			return
		}
	}
	t.Fatalf("Qwen3.8 missed after unrelated configs: %+v", d)
}

func TestModelDiscoveryConfigOnlyAfterUnrelatedFiles(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 2050; i++ {
		modelFixture(t, root, fmt.Sprintf("a/%04d/config.json", i), `{"theme":"dark"}`)
	}
	modelFixture(t, root, "z/Qwen3.8/config.json", `{"model_type":"qwen3_8","hidden_size":4096}`)
	d, err := DiscoverModels(context.Background(), testPlan(t, root, nil), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Components) != 1 || d.Components[0]["name"] != "Qwen3.8" || d.Diagnostics.ConfigReads != 2051 || d.Diagnostics.ModelsObserved != 1 {
		t.Fatalf("late config-only model missing: %+v", d)
	}
}

func TestModelDiscoveryNestedAlternateAndCard(t *testing.T) {
	root := t.TempDir()
	modelFixture(t, root, "Qwen3.8/model_config.json", `{"model_config":{"text_config":{"model_type":"qwen3_8","hidden_size":4096}},"secret":"PRIVATE-CANARY"}`)
	modelFixture(t, root, "Qwen3.8/model_card.md", "---\nlicense: Apache-2.0\npipeline_tag: text-generation\n---\nPRIVATE-CANARY\n")
	d, err := DiscoverModels(context.Background(), testPlan(t, root, nil), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Components) != 1 || d.Diagnostics.ModelsObserved != 1 {
		t.Fatalf("nested model missing: %+v", d)
	}
	props := observationProperties(t, d.Components[0])
	if len(props["koda:domain:model-card"]) != 1 {
		t.Fatal("model_card.md not applied")
	}
	docs := map[string][]byte{}
	if err := AddDiscoveredModels(context.Background(), docs, []ModelDiscovery{d}, true); err != nil {
		t.Fatal(err)
	}
	for _, raw := range docs {
		if strings.Contains(string(raw), "PRIVATE-CANARY") {
			t.Fatal("config/card content leaked")
		}
	}
}

func TestModelDiscoveryMalformedAndAbsentEvidence(t *testing.T) {
	root := t.TempDir()
	modelFixture(t, root, "normal/config.json", `{"theme":"dark"}`)
	modelFixture(t, root, "normal2/config.json", `{"name":"Pretend model","model_type":"application"}`)
	modelFixture(t, root, "broken/config.json", `{"model_type":"qwen","hidden_size":4096,`)
	modelFixture(t, root, "broken-with-shards/config.json", `{broken`)
	modelFixture(t, root, "broken-with-shards/model.safetensors.index.json", `{"weight_map":{}}`)
	d, err := DiscoverModels(context.Background(), testPlan(t, root, nil), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Components) != 0 || d.Diagnostics.ConfigsWithoutEvidence != 2 || d.Diagnostics.ConfigsUnreadable != 2 {
		t.Fatalf("wrong evidence classification: %+v", d)
	}
	if len(d.Issues) != 2 {
		t.Fatalf("missing failed config diagnostics: %+v", d.Issues)
	}
	for _, issue := range d.Issues {
		if issue.Code != "model_config_unavailable" {
			t.Fatalf("wrong failure reason: %+v", issue)
		}
	}
}

func TestModelDiscoveryNoEvidenceDiagnostics(t *testing.T) {
	root := t.TempDir()
	modelFixture(t, root, "config.json", `{"theme":"dark"}`)
	d, err := DiscoverModels(context.Background(), testPlan(t, root, nil), "")
	if err != nil {
		t.Fatal(err)
	}
	docs := map[string][]byte{}
	if err := AddDiscoveredModels(context.Background(), docs, []ModelDiscovery{d}, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(docs["aibom.cdx.json"]), "no-model-evidence") || len(d.Issues) != 0 {
		t.Fatalf("missing clean empty status: %s", docs["aibom.cdx.json"])
	}
}

func TestModelDiscoveryExplicitSafeIdentity(t *testing.T) {
	for _, tc := range []struct{ identity, want string }{
		{"Qwen/Qwen3.8-27B", "Qwen/Qwen3.8-27B"},
		{"Qwen3.8-27B", "Qwen3.8-27B"},
		{"/private/users/secret/model", "v1"},
		{"https://secret.invalid/model?token=private", "v1"},
	} {
		t.Run(tc.want+tc.identity[:1], func(t *testing.T) {
			root := t.TempDir()
			modelFixture(t, root, "v1/params.json", fmt.Sprintf(`{"model_type":"qwen3_8","n_embd":4096,"_name_or_path":%q}`, tc.identity))
			d, err := DiscoverModels(context.Background(), testPlan(t, root, nil), "")
			if err != nil {
				t.Fatal(err)
			}
			if len(d.Components) != 1 || d.Components[0]["name"] != tc.want {
				t.Fatalf("wrong identity: %+v", d.Components)
			}
			raw, _ := json.Marshal(d)
			if tc.want == "v1" && strings.Contains(string(raw), tc.identity) {
				t.Fatal("private identity leaked")
			}
		})
	}
}

func TestModelDiscoveryBudgetsAreIndependentAndExplained(t *testing.T) {
	root := t.TempDir()
	modelFixture(t, root, "ordinary/config.json", `{"theme":"dark"}`)
	modelFixture(t, root, "models/Qwen/config.json", `{"model_type":"qwen","hidden_size":4096}`)
	modelFixture(t, root, "models/Qwen/model.safetensors.index.json", `{"weight_map":{}}`)
	plan := testPlan(t, root, nil)
	r, err := plan.OpenRoot()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	s := modelScanner{ctx: context.Background(), plan: plan, root: r, admitted: map[string]bool{"ordinary/config.json": true, "models/Qwen/config.json": true}, evidenceDirs: map[string]bool{"models/Qwen": true}, modelDirs: map[string]bool{}, configReads: maxConfigReads}
	s.huggingFace("ordinary/config.json")
	if s.result.Diagnostics.ConfigsSkipped != 1 || !s.result.Diagnostics.ConfigReadLimitReached || s.result.Diagnostics.ConfigsUnreadable != 0 {
		t.Fatalf("ordinary budget diagnostics: %+v", s.result.Diagnostics)
	}
	s.huggingFace("models/Qwen/config.json")
	if len(s.result.Components) != 1 || s.reads != 1 {
		t.Fatal("config scan budget starved proven model")
	}
	s.modelDirs = map[string]bool{}
	s.reads = maxModelReads
	s.huggingFace("models/Qwen/config.json")
	if !s.result.Diagnostics.ModelReadLimitReached || len(s.result.Issues) != 1 || s.result.Issues[0].Code != "model_metadata_budget_exhausted" || s.result.Issues[0].Path != "models/Qwen/config.json" {
		t.Fatalf("model budget silently omitted: %+v", s.result)
	}
}

func TestUnreadableModelConfigDiagnostic(t *testing.T) {
	plan := testPlan(t, t.TempDir(), nil)
	plan.Issues = append(plan.Issues, model.Issue{Status: "permission_denied", Path: "models/Qwen3.8/config.json"})
	d, err := DiscoverModels(context.Background(), plan, "")
	if err != nil {
		t.Fatal(err)
	}
	if d.Diagnostics.ConfigsUnreadable != 1 || len(d.Issues) == 0 || d.Issues[0].Code != "model_permission_denied" {
		t.Fatalf("%+v %+v", d.Diagnostics, d.Issues)
	}
}

func TestModelPagingAndStrongSettings(t *testing.T) {
	root := t.TempDir()
	modelFixture(t, root, "model/settings.json", `{"model_type":"qwen3","architectures":["Qwen3ForCausalLM"],"hidden_size":4096}`)
	modelFixture(t, root, "ordinary/settings.json", `{"model_type":"theme","name":"not a model"}`)
	b, err := os.ReadFile(fixture("model.safetensors"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a.safetensors", "b.safetensors", "c.safetensors"} {
		if err := os.WriteFile(filepath.Join(root, name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	plan := testPlan(t, root, nil)
	first, err := DiscoverModelsWithOptions(context.Background(), plan, "", nil, ModelDiscoveryOptions{MaxModelReads: 2})
	if err != nil {
		t.Fatal(err)
	}
	if first.Diagnostics.ModelsObserved != 3 || first.Diagnostics.RemainingArtifacts != 1 || first.Diagnostics.NextCursor != "b.safetensors" {
		t.Fatalf("bad page %+v", first.Diagnostics)
	}
	second, err := DiscoverModelsWithOptions(context.Background(), plan, "", nil, ModelDiscoveryOptions{MaxModelReads: 2, StartAfter: first.Diagnostics.NextCursor})
	if err != nil {
		t.Fatal(err)
	}
	if second.Diagnostics.ModelsObserved != 2 || second.Diagnostics.NextCursor != "" || second.Diagnostics.RemainingArtifacts != 0 {
		t.Fatalf("bad resumed page %+v", second.Diagnostics)
	}
}

func TestDefaultModelBudgetFinds2050Artifacts(t *testing.T) {
	root := t.TempDir()
	b, err := os.ReadFile(fixture("model.safetensors"))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2050; i++ {
		if err := os.WriteFile(filepath.Join(root, fmt.Sprintf("m%04d.safetensors", i)), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	result, err := DiscoverModels(context.Background(), testPlan(t, root, nil), "")
	if err != nil {
		t.Fatal(err)
	}
	if result.Diagnostics.ModelsObserved != 2050 || result.Diagnostics.ModelReadLimitReached {
		t.Fatalf("%+v", result.Diagnostics)
	}
}
