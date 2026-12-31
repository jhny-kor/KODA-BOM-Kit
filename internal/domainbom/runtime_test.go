package domainbom

import (
	"koda.local/security-sbom-linux/internal/model"
	"testing"
)

func TestAssociateRuntimeModels(t *testing.T) {
	component := func(id, location, repo string) map[string]any {
		return map[string]any{"bom-ref": id, "type": "machine-learning-model", "properties": []property{prop("path", location), prop("cache-repository", repo), prop("runtime-state", "not-observed")}}
	}
	process := model.ProcessLink{PID: 42, Executable: "usr/bin/vllm", ModelRuntime: &model.ModelRuntime{Engine: "vllm"}, ModelReferences: []string{"Org/M"}, FilesystemComparable: true}
	t.Run("unique repository", func(t *testing.T) {
		c := component("one", "models/M/config.json", "Org/M")
		got := AssociateRuntimeModels([]ModelDiscovery{{Components: []map[string]any{c}}}, []RuntimeModelEvidence{{Process: process}})
		if len(got) != 1 || runtimeProperty(c, "runtime-state") != "referenced-by-running-process" {
			t.Fatalf("%v", got)
		}
	})
	t.Run("ambiguous repository", func(t *testing.T) {
		a, b := component("one", "a/config.json", "Org/M"), component("two", "b/config.json", "Org/M")
		got := AssociateRuntimeModels([]ModelDiscovery{{Components: []map[string]any{a, b}}}, []RuntimeModelEvidence{{Process: process}})
		if len(got) != 2 || runtimeProperty(a, "runtime-state") != "not-observed" {
			t.Fatalf("ambiguous association: %v", got)
		}
	})
	t.Run("unverified declaration deduplicated", func(t *testing.T) {
		got := AssociateRuntimeModels(nil, []RuntimeModelEvidence{{Process: process}, {Process: process}})
		got = AssociateRuntimeModels(got, []RuntimeModelEvidence{{Process: process}})
		if len(got) != 1 || len(got[0].Components) != 1 || runtimeProperty(got[0].Components[0], "verification") != "unverified" || runtimeProperty(got[0].Components[0], "path") != "" {
			t.Fatalf("%v", got)
		}
	})
	t.Run("foreign path needs mapping", func(t *testing.T) {
		process.FilesystemComparable = false
		process.ModelReferences = []string{"models/M"}
		process.ModelPathReferences = process.ModelReferences
		c := component("one", "srv/models/M/config.json", "")
		got := AssociateRuntimeModels([]ModelDiscovery{{Components: []map[string]any{c}}}, []RuntimeModelEvidence{{Process: process}})
		if len(got) != 2 || runtimeProperty(c, "runtime-state") != "not-observed" {
			t.Fatal("foreign path associated")
		}
		AssociateRuntimeModels(got, []RuntimeModelEvidence{{Process: process, HostPaths: map[string]string{"models/M": "srv/models/M"}}})
		if runtimeProperty(c, "runtime-state") != "referenced-by-running-process" {
			t.Fatal("mapped path not associated")
		}
	})
}

func TestRuntimeOllamaBlobOwner(t *testing.T) {
	c := map[string]any{"type": "machine-learning-model", "bom-ref": "manifest", "properties": []property{prop("path", "models/manifests/M"), prop("runtime-state", "not-observed")}}
	blob := map[string]any{"type": "file", "bom-ref": "blob", "properties": []property{prop("path", "models/blobs/sha256-a")}}
	d := ModelDiscovery{Components: []map[string]any{c, blob}, Dependencies: []map[string]any{{"ref": "manifest", "dependsOn": []string{"blob"}}}}
	p := model.ProcessLink{PID: 1, FilesystemComparable: true, ModelRuntime: &model.ModelRuntime{Engine: "ollama"}, ModelReferences: []string{"models/blobs/sha256-a"}, ModelPathReferences: []string{"models/blobs/sha256-a"}}
	AssociateRuntimeModels([]ModelDiscovery{d}, []RuntimeModelEvidence{{Process: p}})
	if runtimeProperty(c, "runtime-state") != "referenced-by-running-process" {
		t.Fatal("blob owner not matched")
	}
	if !HasAdmittedModelPath([]ModelDiscovery{d}, "models/blobs/sha256-a") {
		t.Fatal("admitted blob missing")
	}
}
