package domainbom

import (
	"encoding/json"
	"path"
	"regexp"
	"strings"
)

// Alternate names are explicit: arbitrary JSON documents are never inspected.
func modelConfigPath(p string) bool {
	switch strings.ToLower(path.Base(p)) {
	case "config.json", "model_config.json", "model-config.json", "params.json", "settings.json":
		return true
	}
	return false
}

func modelEvidencePath(p string) bool {
	lower := strings.ToLower(p)
	if strings.HasSuffix(lower, ".safetensors") || strings.HasSuffix(lower, ".gguf") || pickleModelFile(p) {
		return true
	}
	switch strings.ToLower(path.Base(p)) {
	case "model.safetensors.index.json", "pytorch_model.bin.index.json", "model_card.md", "model_card.json":
		return true
	}
	return strings.Contains(p, "/snapshots/") && strings.Contains(p, "models--") && modelConfigPath(p)
}

// Only known model configuration containers are followed, to a fixed depth.
// Output remains a field allowlist in huggingFace, never raw configuration.
func modelConfigFields(doc map[string]json.RawMessage, depth int) map[string]json.RawMessage {
	out := make(map[string]json.RawMessage, len(doc))
	for k, v := range doc {
		out[k] = v
	}
	if depth >= 3 {
		return out
	}
	for _, key := range []string{"model", "model_config", "config", "text_config", "language_config", "llm_config"} {
		var nested map[string]json.RawMessage
		if json.Unmarshal(doc[key], &nested) != nil || nested == nil {
			continue
		}
		for k, v := range modelConfigFields(nested, depth+1) {
			out[k] = v
		}
	}
	return out
}

var safeModelName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

func modelStorePath(p string) bool {
	lower := "/" + strings.ToLower(p)
	return strings.Contains(lower, "/models/") || strings.Contains(lower, "/huggingface/") || strings.Contains(lower, "/models--") || strings.Contains(lower, "/.lmstudio/") || strings.Contains(lower, "/.ollama/")
}
