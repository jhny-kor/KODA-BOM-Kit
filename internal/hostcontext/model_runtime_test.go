package hostcontext

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestModelRuntimeKeepsOnlyAllowlistedLaunchOptions(t *testing.T) {
	args := []string{"/usr/bin/python3", "-m", "vllm.entrypoints.openai.api_server",
		"--model", "Qwen/Qwen2.5-72B", "--tensor-parallel-size", "4", "--max-model-len=65536",
		"--enable-lora", "--lora-modules", "adapter=/private/adapter", "--api-key", "SECRET",
	}
	got := parseModelRuntime(strings.Join(args, "\x00"))
	if got == nil || got.Engine != "vllm" || got.RequestedTensorParallel != 4 || got.RequestedContextLength != 65536 ||
		got.RequestedLoRA == nil || !*got.RequestedLoRA || !got.LoRAAdapterDeclaration || got.ReportedEffectiveContext != 0 {
		t.Fatalf("unexpected launch evidence %+v", got)
	}
	raw, _ := json.Marshal(got)
	for _, private := range []string{"SECRET", "/private/", "api-key", "entrypoints"} {
		if strings.Contains(string(raw), private) {
			t.Fatalf("raw argument persisted: %s", raw)
		}
	}
	if got := parseModelRuntime("vllm\x00--tensor-parallel-size=2\x00--tp-size=4\x00--enable-lora\x00--no-enable-lora"); got == nil || got.RequestedTensorParallel != 0 || got.RequestedLoRA != nil {
		t.Fatalf("conflicting options treated as known: %+v", got)
	}
	if got := parseModelRuntime("curl\x00https://vllm\x00--max-model-len=64"); got != nil {
		t.Fatal("model server inferred from an unrelated argument")
	}
}
