package domainbom

import (
	"fmt"
	"slices"
	"strings"

	"koda.local/security-sbom-linux/internal/model"
)

// RuntimeModelEvidence contains only allowlisted launch selectors. HostPaths
// maps container paths through locally observed mount identities; it does not
// admit additional files to a scan.
type RuntimeModelEvidence struct {
	Process   model.ProcessLink
	HostPaths map[string]string
}

// AssociateRuntimeModels annotates unique admitted models and records otherwise
// unobserved repository declarations separately from filesystem discoveries.
// Launch intent never establishes that weights were loaded or requests served.
func AssociateRuntimeModels(discoveries []ModelDiscovery, evidence []RuntimeModelEvidence) []ModelDiscovery {
	declarations := ModelDiscovery{Scope: "runtime"}
	declared := map[string]map[string]any{}
	issueCodes := map[string]bool{}
	for _, d := range discoveries {
		for _, issue := range d.Issues {
			issueCodes[issue.Code] = true
		}
		for _, c := range d.Components {
			if runtimeProperty(c, "observation") == "process-launch-declaration" {
				declared[runtimeProperty(c, "model-selector")] = c
			}
		}
	}
	report := func(code string) {
		if !issueCodes[code] {
			declarations.Issues = append(declarations.Issues, model.Issue{Collector: "ai-models", Status: "incomplete", Code: code, Message: "runtime model selector could not be uniquely associated with admitted local model evidence"})
			issueCodes[code] = true
		}
	}
	for _, e := range evidence {
		p := e.Process
		if p.ModelRuntime == nil || p.ExecutableDeleted || len(p.ModelReferences) == 0 {
			continue
		}
		if len(p.ModelReferences) != 1 {
			report("runtime_selector_ambiguous")
			continue
		}
		selector := p.ModelReferences[0]
		isPath := slices.Contains(p.ModelPathReferences, selector)
		hostPath := selector
		if isPath && !p.FilesystemComparable {
			hostPath = e.HostPaths[selector]
		}
		var matches []map[string]any
		repositoryObserved := false
		for _, d := range discoveries {
			for _, c := range d.Components {
				if c["type"] != "machine-learning-model" || runtimeProperty(c, "observation") == "process-launch-declaration" {
					continue
				}
				repoMatch := !isPath && runtimeProperty(c, "cache-repository") == selector
				repositoryObserved = repositoryObserved || repoMatch
				if d.Scope != "" && !d.HostPath {
					continue
				}
				if isPath && hostPath != "" && runtimeModelPathMatch(d, c, hostPath) || repoMatch && p.FilesystemComparable {
					matches = append(matches, c)
				}
			}
		}
		if len(matches) == 1 {
			markRuntimeReference(matches[0], p)
			continue
		}
		// Paths can be excluded or unavailable. Never turn those into invented files.
		if len(matches) > 1 {
			report("runtime_model_ambiguous")
			continue
		}
		if isPath {
			report("runtime_path_unmatched")
			continue
		}
		if repositoryObserved {
			report("runtime_namespace_unverified")
			continue
		}
		if !huggingFaceRepo.MatchString(selector) {
			continue
		}
		report("runtime_repository_unverified")
		key := selector
		c := declared[key]
		if c == nil {
			c = map[string]any{"type": "machine-learning-model", "bom-ref": ref("runtime-model", key), "name": selector,
				"properties": []property{prop("observation", "process-launch-declaration"), prop("verification", "unverified"), prop("runtime-state", "declared-by-running-process"), prop("runtime-engine", p.ModelRuntime.Engine), prop("model-selector", selector), prop("weight-digest", "not-observed")}}
			declared[key] = c
			declarations.Components = append(declarations.Components, c)
		}
		addRuntimeProperty(c, prop("runtime-engine", p.ModelRuntime.Engine))
		addRuntimeProperty(c, prop("serving-process", fmt.Sprintf("pid %d %s", p.PID, p.Executable)))
	}
	if len(declarations.Components) > 0 || len(declarations.Issues) > 0 {
		discoveries = append(discoveries, declarations)
	}
	return discoveries
}

func runtimeProperty(c map[string]any, name string) string {
	props, _ := c["properties"].([]property)
	for _, p := range props {
		if p.Name == "koda:domain:"+name {
			return p.Value
		}
	}
	return ""
}
func addRuntimeProperty(c map[string]any, p property) {
	props, _ := c["properties"].([]property)
	if !slices.Contains(props, p) {
		c["properties"] = append(props, p)
	}
}
func markRuntimeReference(c map[string]any, p model.ProcessLink) {
	props, _ := c["properties"].([]property)
	for i := range props {
		if props[i].Name == "koda:domain:runtime-state" {
			props[i].Value = "referenced-by-running-process"
		}
	}
	c["properties"] = props
	addRuntimeProperty(c, prop("runtime-binding-evidence", "process-launch-selector"))
	addRuntimeProperty(c, prop("serving-process", fmt.Sprintf("pid %d %s", p.PID, p.Executable)))
}

// HasAdmittedModelPath checks existing discovery evidence without reading files.
func HasAdmittedModelPath(discoveries []ModelDiscovery, selector string) bool {
	for _, d := range discoveries {
		if d.Scope != "" && !d.HostPath {
			continue
		}
		for _, c := range d.Components {
			if c["type"] != "machine-learning-model" {
				continue
			}
			if runtimeModelPathMatch(d, c, selector) {
				return true
			}
		}
	}
	return false
}

func runtimeModelPathMatch(d ModelDiscovery, c map[string]any, selector string) bool {
	matches := func(item map[string]any) bool {
		location := runtimeProperty(item, "path")
		return location == selector || strings.HasPrefix(location, selector+"/")
	}
	if matches(c) {
		return true
	}
	// Ollama runners select a blob rather than its manifest. A unique observed
	// dependency edge can associate that blob with its owning model.
	for _, edge := range d.Dependencies {
		if edge["ref"] != c["bom-ref"] {
			continue
		}
		targets, _ := edge["dependsOn"].([]string)
		for _, item := range d.Components {
			id, _ := item["bom-ref"].(string)
			if item["type"] == "file" && slices.Contains(targets, id) && matches(item) {
				return true
			}
		}
	}
	return false
}
