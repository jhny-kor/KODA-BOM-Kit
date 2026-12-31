package hostcontext

import (
	"path"
	"slices"
	"strconv"
	"strings"

	"koda.local/security-sbom-linux/internal/model"
)

var runtimeServers = []string{"vllm", "sglang", "llama-server", "text-generation-launcher", "text-generation-server", "lmdeploy", "ollama", "llama-cli", "tritonserver"}

func serverEngine(args []string) (string, []string) {
	if len(args) == 0 {
		return "", nil
	}
	name := path.Base(args[0])
	if slices.Contains(runtimeServers, name) {
		return name, args[1:]
	}
	if !strings.HasPrefix(name, "python") || len(args) < 2 {
		return "", nil
	}
	if name := path.Base(args[1]); slices.Contains(runtimeServers, name) {
		return name, args[2:]
	}
	if len(args) > 2 && args[1] == "-m" {
		switch args[2] {
		case "vllm", "vllm.entrypoints.openai.api_server", "vllm.entrypoints.cli.main":
			return "vllm", args[3:]
		case "sglang.launch_server":
			return "sglang", args[3:]
		case "lmdeploy.serve.openai.api_server":
			return "lmdeploy", args[3:]
		}
	}
	return "", nil
}

func parseModelRuntime(cmdline string) *model.ModelRuntime {
	engine, args := serverEngine(strings.Split(strings.TrimRight(cmdline, "\x00"), "\x00"))
	if engine == "" {
		return nil
	}
	out := &model.ModelRuntime{Engine: engine}
	tp, context, lora := flagNumber{}, flagNumber{}, flagNumber{}
	for i, arg := range args {
		if arg == "--" {
			break
		}
		name, value, inline := strings.Cut(arg, "=")
		if !inline && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
			value = args[i+1]
		}
		switch {
		case (engine == "vllm" || engine == "sglang" || engine == "lmdeploy") &&
			slices.Contains([]string{"--tensor-parallel-size", "--tp-size", "--tp"}, name):
			tp.add(value, 4096)
		case engine == "vllm" && name == "--max-model-len",
			engine == "sglang" && name == "--context-length",
			engine == "llama-server" && (name == "--ctx-size" || name == "-c"),
			engine == "lmdeploy" && name == "--session-len":
			context.add(value, 1<<30)
		case name == "--enable-lora":
			if !inline || value == "true" {
				lora.add("1", 2)
			} else if value == "false" {
				lora.add("2", 2)
			} else {
				lora.add("", 2)
			}
		case name == "--no-enable-lora":
			lora.add("2", 2)
		case (name == "--lora-modules" || name == "--lora-path" || name == "--lora") && value != "":
			out.LoRAAdapterDeclaration = true
		}
	}
	out.RequestedTensorParallel = tp.result()
	out.RequestedContextLength = context.result()
	if v := lora.result(); v != 0 {
		enabled := v == 1
		out.RequestedLoRA = &enabled
	}
	return out
}

type flagNumber struct {
	value   int
	invalid bool
}

func (f *flagNumber) add(raw string, maxValue int) {
	v, err := strconv.Atoi(raw)
	if err != nil || v < 1 || v > maxValue || f.value != 0 && f.value != v {
		f.invalid = true
		return
	}
	f.value = v
}

func (f flagNumber) result() int {
	if f.invalid {
		return 0
	}
	return f.value
}
