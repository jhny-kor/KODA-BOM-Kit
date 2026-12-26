package domainbom

import (
	"testing"

	"koda.local/security-sbom-linux/internal/model"
)

func TestAmbiguousModelSelectorsKeepGPUAssociationUnverified(t *testing.T) {
	modelWithRef := func(ref string) object {
		return object{"type": "machine-learning-model", "bom-ref": ref,
			"properties": []property{prop("cache-repository", "Qwen/Qwen2.5"), prop("path", "models/Qwen/config.json")}}
	}
	first, second := modelWithRef("qwen-a"), modelWithRef("qwen-b")
	link := model.ProcessLink{PID: 42, Executable: "usr/bin/vllm", FilesystemComparable: true, ModelRuntime: &model.ModelRuntime{Engine: "vllm"},
		NVIDIAProcessKey: "42/112", NVIDIAModelBinding: "unverified", ModelReferences: []string{"Qwen/Qwen2.5"}}
	for _, candidates := range [][]ModelDiscovery{
		{{Components: []object{first, second}}},
		{{Components: []object{first}}, {Scope: "named-volume", HostPath: true, Components: []object{second}}},
		{{Components: []object{first}}, {Scope: "named-volume", HostPath: true, Components: []object{second}}, {Components: []object{second}}},
	} {
		links := []model.ProcessLink{link}
		MarkNVIDIAModels(candidates, links)
		if links[0].NVIDIAModelBinding != "unverified" || links[0].NVIDIAModelRef != "" {
			t.Fatalf("ambiguous repository produced an attribution: %+v", links[0])
		}
	}
}
