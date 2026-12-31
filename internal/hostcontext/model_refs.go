package hostcontext

import (
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
)

var modelOptions = []string{"--model", "--model-id", "--model-path", "--model-repository", "--model-dir"}

// Keep in step with domainbom.huggingFaceRepo.
var repositoryID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}/[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$`)

// parseModelReferences returns the local model paths (root-relative) or
// Hugging Face repository IDs a model server was started with. Other
// arguments are not kept. Ollama runner paths describe only the observed runner.
func parseModelReferences(cmdline string, denied []string) []string {
	refs, _ := modelReferenceEvidence(cmdline, denied)
	return refs
}

func modelReferenceEvidence(cmdline string, denied []string) ([]string, []string) {
	engine, args := serverEngine(strings.Split(strings.TrimRight(cmdline, "\x00"), "\x00"))
	if engine == "" {
		return nil, nil
	}
	if engine == "ollama" && (len(args) == 0 || args[0] != "runner") {
		return nil, nil
	}
	var refs, paths []string
	add := func(v string) {
		absolute := strings.HasPrefix(v, "/")
		if absolute {
			p := safeRuntimePath(v)
			if p == "" || blocked(p, denied) {
				return
			}
			v = p
		} else if engine == "ollama" || !repositoryID.MatchString(v) {
			return
		}
		if !slices.Contains(refs, v) && len(refs) < 8 {
			refs = append(refs, v)
			if absolute {
				paths = append(paths, v)
			}
		}
	}
	for i, a := range args {
		if a == "--" {
			break
		}
		name, value, inline := strings.Cut(a, "=")
		if slices.Contains(modelOptions, name) || (strings.HasPrefix(engine, "llama") && name == "-m") {
			if inline {
				add(value)
			} else if i+1 < len(args) {
				add(args[i+1])
			}
		}
		if engine == "vllm" && i == 0 && a == "serve" && i+1 < len(args) {
			add(args[i+1])
		}
	}
	sort.Strings(refs)
	sort.Strings(paths)
	return refs, paths
}

// safeRuntimePath converts an absolute /proc path to a root-relative one.
func safeRuntimePath(p string) string {
	p = strings.TrimSuffix(p, " (deleted)")
	if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\x00\r\n") {
		return ""
	}
	return strings.TrimPrefix(path.Clean(p), "/")
}
